//! The server side of a TLS 1.3 connection (RFC 8446) over a socket: the full
//! handshake, then application data, KeyUpdate and close_notify. TLS 1.3 only, a
//! full handshake every time (no session tickets, so no resumption and no 0-RTT
//! data to replay), and no client certificates yet.
//!
//! Negotiation, all server preference:
//!   - suite: schedule.preference;
//!   - group: kex.preference, hybrid post-quantum first. When the client lists a
//!     group vent prefers but sent no share for it, vent asks for that share with a
//!     HelloRetryRequest rather than settle for a classical share it did send: one
//!     round trip more, and the session is post-quantum. `pq_only` refuses a
//!     client with no hybrid group (insufficient_security);
//!   - ALPN: http/1.1, or no_application_protocol when the client offers ALPN
//!     without it;
//!   - signature: the identity's one scheme, which the client must list;
//!   - client certificates: with `client_ca` set vent asks for one
//!     (CertificateRequest). A client may send none; one it sends must reach the
//!     CA file (peer.zig) and prove its key, and its name is then `peerName`.
//!
//! Records are held to what RFC 8446 §5 allows at each step: plaintext handshake
//! records only until the first keys, a ChangeCipherSpec only during the handshake
//! and only as the single byte 1 (it is dropped, for middlebox compatibility), no
//! handshake message spanning a key change, no zero-length handshake fragment, and
//! no record past 2^14 bytes of plaintext. A run of empty records is cut off. Any
//! violation sends the matching fatal alert and ends the connection.
//!
//! Every read has a deadline and polls in slices, so a stop of the server is seen.

const std = @import("std");
const clock = @import("../base/clock.zig");
const posix = std.posix;
const schedule = @import("schedule.zig");
const kex = @import("kex.zig");
const hello = @import("hello.zig");
const identity = @import("identity.zig");
const wire = @import("wire.zig");
const peer = @import("peer.zig");
const x509 = @import("x509.zig");

pub const Config = struct {
    /// Guards `current` and every identity's `holders`.
    mu: std.Thread.Mutex = .{},
    /// The identity a handshake starting now takes; `swap` replaces it (SIGHUP).
    /// A handshake holds its identity from `acquire` to `release`, counted under
    /// `mu`, so one replaced is freed only once `idle`: never while a handshake can
    /// still sign with it, however long that handshake is held up.
    current: *identity.Identity,
    pq_only: bool = false,
    /// The CAs a client certificate must reach; null asks for none.
    client_ca: ?*const std.crypto.Certificate.Bundle = null,

    pub fn init(id: *identity.Identity, pq_only: bool) Config {
        return .{ .current = id, .pq_only = pq_only };
    }

    pub fn acquire(self: *Config) *const identity.Identity {
        self.mu.lock();
        defer self.mu.unlock();
        self.current.holders += 1;
        return self.current;
    }

    pub fn release(self: *Config, id: *const identity.Identity) void {
        self.mu.lock();
        defer self.mu.unlock();
        @constCast(id).holders -= 1;
    }

    /// Serves `id` from the next handshake on; returns the identity it replaces.
    pub fn swap(self: *Config, id: *identity.Identity) *identity.Identity {
        self.mu.lock();
        defer self.mu.unlock();
        const old = self.current;
        self.current = id;
        return old;
    }

    /// Whether no handshake holds `id`.
    pub fn idle(self: *Config, id: *const identity.Identity) bool {
        self.mu.lock();
        defer self.mu.unlock();
        return id.holders == 0;
    }
};

pub const Alert = enum(u8) {
    close_notify = 0,
    unexpected_message = 10,
    bad_record_mac = 20,
    record_overflow = 22,
    handshake_failure = 40,
    bad_certificate = 42,
    unsupported_certificate = 43,
    certificate_expired = 45,
    unknown_ca = 48,
    illegal_parameter = 47,
    decode_error = 50,
    decrypt_error = 51,
    protocol_version = 70,
    insufficient_security = 71,
    internal_error = 80,
    user_canceled = 90,
    missing_extension = 109,
    no_application_protocol = 120,
    _,
};

pub const Error = error{
    /// vent sent a fatal alert, `Conn.sent_alert`, and the connection is over.
    AlertSent,
    /// The client sent a fatal alert, `Conn.peer_alert`.
    AlertReceived,
    /// The client closed the connection without close_notify.
    Closed,
    Timeout,
};

/// What fails a handshake or a record, each the alert it sends.
const Fatal = error{
    Decode,
    IllegalParameter,
    Unexpected,
    HandshakeFailure,
    ProtocolVersion,
    InsufficientSecurity,
    MissingExtension,
    NoAlpn,
    DecryptError,
    BadRecordMac,
    RecordOverflow,
    BadCertificate,
    UnsupportedCertificate,
    CertificateExpired,
    UnknownCa,
    Internal,
};

fn alertFor(e: Fatal) Alert {
    return switch (e) {
        error.Decode => .decode_error,
        error.IllegalParameter => .illegal_parameter,
        error.Unexpected => .unexpected_message,
        error.HandshakeFailure => .handshake_failure,
        error.ProtocolVersion => .protocol_version,
        error.InsufficientSecurity => .insufficient_security,
        error.MissingExtension => .missing_extension,
        error.NoAlpn => .no_application_protocol,
        error.DecryptError => .decrypt_error,
        error.BadRecordMac => .bad_record_mac,
        error.RecordOverflow => .record_overflow,
        error.BadCertificate => .bad_certificate,
        error.UnsupportedCertificate => .unsupported_certificate,
        error.CertificateExpired => .certificate_expired,
        error.UnknownCa => .unknown_ca,
        error.Internal => .internal_error,
    };
}

const record_max = schedule.header_len + schedule.max_cipher;
/// The largest handshake message read: a ClientHello as long as RFC 8446's syntax
/// allows (131396 bytes, its 4-byte header apart); a longer one is decode_error.
const hs_max = 4 + 131396;
const flight_max = 32 << 10;
const poll_slice_ms = 200;
const max_empty = 32;
/// 0-RTT ciphertext skipped at most, two full records: vent never accepts early
/// data, so an honest client sends little or none.
const early_skip_max = 2 * schedule.max_cipher;
/// Records one key seals before vent updates it: RFC 8446 §5.5 keeps AES-GCM safe
/// to about 2^24.5 full records per key, and one limit for every suite is simpler.
pub const rekey_after: u64 = 1 << 23;
/// Records the client may seal under one key: past `rekey_after` vent asks it to
/// update, and at this limit, still below AES-GCM's, it closes the connection.
pub const read_limit: u64 = 2 * rekey_after;
/// KeyUpdates one connection may send: an honest client sends one per millions
/// of records, so this is far past any, and a flood of them is cut off.
pub const max_key_updates = 128;
const alpn_http11 = "http/1.1";

/// What an established connection keeps while it waits for its next request,
/// or for the rest of one: its keys and counters, apart from the buffers a worker
/// serves it with, and in `carry` what the client sent that was not yet read (a
/// record half in, plaintext decrypted and not yet taken, a piece of a
/// post-handshake message), held in memory from `save`'s allocator until
/// `restore` puts it back or `drop` lets it go.
pub const Saved = struct {
    session: schedule.Any = undefined,
    group: ?kex.Group = null,
    suite: ?schedule.Suite = null,
    peer_alert: ?u8 = null,
    eof: bool = false,
    empty: u32 = 0,
    key_updates: u32 = 0,
    asked_update: bool = false,
    peer_name_buf: [128]u8 = undefined,
    peer_name_len: usize = 0,
    carry: []u8 = &.{},
    carry_in: usize = 0,
    carry_plain: usize = 0,

    /// Zeroes and frees the carry, then zeroes the rest.
    pub fn drop(self: *Saved, gpa: std.mem.Allocator) void {
        if (self.carry.len > 0) {
            std.crypto.secureZero(u8, self.carry);
            gpa.free(self.carry);
        }
        self.wipe();
    }

    pub fn wipe(self: *Saved) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
        self.carry = &.{};
    }
};

pub const Conn = struct {
    fd: posix.socket_t = -1,
    cfg: *Config,
    stop: ?*const std.atomic.Value(bool) = null,

    session: schedule.Any = undefined,
    in_handshake: bool = true,
    group: ?kex.Group = null,
    suite: ?schedule.Suite = null,
    retried: bool = false,
    /// Whether the client sent its one middlebox ChangeCipherSpec.
    ccs_seen: bool = false,
    /// Bytes of 0-RTT data still to skip: a client that offered early_data, which
    /// vent never accepts, may send it, and RFC 8446 §4.2.10 has it skipped.
    skip_early: usize = 0,
    sent_alert: ?Alert = null,
    peer_alert: ?u8 = null,
    eof: bool = false,
    closed: bool = false,
    empty: u32 = 0,
    key_updates: u32 = 0,
    asked_update: bool = false,
    peer_name_buf: [128]u8 = undefined,
    peer_name_len: usize = 0,
    peer_leaf: [8 << 10]u8 = undefined,

    in: [2 * record_max]u8 = undefined,
    in_start: usize = 0,
    in_end: usize = 0,
    plain: [schedule.max_cipher]u8 = undefined,
    plain_pos: usize = 0,
    plain_len: usize = 0,
    hs: [hs_max]u8 = undefined,
    hs_len: usize = 0,
    /// The most of `hs` written since the last wipe, which wipes no more.
    hs_used: usize = 0,
    flight: [flight_max]u8 = undefined,
    out: [schedule.header_len + schedule.max_plain + 1 + 16]u8 = undefined,
    scratch: [schedule.max_plain + 1]u8 = undefined,

    /// Zeroes what a connection leaves behind: its keys and secrets, and the
    /// plaintext it decrypted or sealed.
    pub fn wipe(self: *Conn) void {
        std.crypto.secureZero(u8, std.mem.asBytes(&self.session));
        std.crypto.secureZero(u8, &self.plain);
        std.crypto.secureZero(u8, &self.scratch);
        std.crypto.secureZero(u8, self.hs[0..self.hs_used]);
        self.hs_used = 0;
        self.suite = null;
        self.closed = true;
        self.in_handshake = true;
        self.plain_pos = 0;
        self.plain_len = 0;
        self.hs_len = 0;
        self.peer_name_len = 0;
    }

    /// Whether nothing of the client's waits in the connection: no ciphertext,
    /// no plaintext, no piece of a handshake message, the handshake over. Only
    /// then may it be `save`d.
    pub fn idle(self: *const Conn) bool {
        return !self.in_handshake and !self.closed and self.in_start == self.in_end and self.plain_pos == self.plain_len and self.hs_len == 0;
    }

    /// The bytes of the client's that `save` would carry.
    pub fn carryLen(self: *const Conn) usize {
        return (self.in_end - self.in_start) + (self.plain_len - self.plain_pos) + self.hs_len;
    }

    /// Moves what an established connection needs into `out`, so this one, with
    /// its buffers, may serve another socket; what is left here, its keys and the
    /// plaintext it read and wrote, is wiped. What the client sent and was not yet
    /// read is carried, in memory from `gpa`; when that cannot be had, this Conn is
    /// left as it was.
    pub fn save(self: *Conn, out: *Saved, gpa: std.mem.Allocator) !void {
        std.debug.assert(!self.in_handshake and !self.closed);
        const n_in = self.in_end - self.in_start;
        const n_plain = self.plain_len - self.plain_pos;
        const carry: []u8 = if (self.carryLen() > 0) try gpa.alloc(u8, self.carryLen()) else &.{};
        @memcpy(carry[0..n_in], self.in[self.in_start..self.in_end]);
        @memcpy(carry[n_in..][0..n_plain], self.plain[self.plain_pos..self.plain_len]);
        @memcpy(carry[n_in + n_plain ..], self.hs[0..self.hs_len]);
        out.* = .{
            .session = self.session,
            .group = self.group,
            .suite = self.suite,
            .peer_alert = self.peer_alert,
            .eof = self.eof,
            .empty = self.empty,
            .key_updates = self.key_updates,
            .asked_update = self.asked_update,
            .peer_name_buf = [_]u8{0} ** 128,
            .peer_name_len = self.peer_name_len,
            .carry = carry,
            .carry_in = n_in,
            .carry_plain = n_plain,
        };
        @memcpy(out.peer_name_buf[0..self.peer_name_len], self.peer_name_buf[0..self.peer_name_len]);
        std.crypto.secureZero(u8, self.in[self.in_start..self.in_end]);
        self.wipe();
    }

    /// Serves `fd` from the state `save` kept, its carry put back where it was
    /// read from; `from` is dropped after. The buffers are not wiped, as `reset`
    /// does once per connection: what another connection left there lies past the
    /// lengths set here, never read.
    pub fn restore(self: *Conn, from: *Saved, fd: posix.socket_t, gpa: std.mem.Allocator) void {
        self.fd = fd;
        self.retried = false;
        self.sent_alert = null;
        self.closed = false;
        self.in_start = 0;
        self.in_end = 0;
        self.plain_pos = 0;
        self.plain_len = 0;
        self.hs_len = 0;
        self.session = from.session;
        self.group = from.group;
        self.suite = from.suite;
        self.peer_alert = from.peer_alert;
        self.eof = from.eof;
        self.empty = from.empty;
        self.key_updates = from.key_updates;
        self.asked_update = from.asked_update;
        self.peer_name_buf = from.peer_name_buf;
        self.peer_name_len = from.peer_name_len;
        self.in_handshake = false;
        const n_hs = from.carry.len - from.carry_in - from.carry_plain;
        @memcpy(self.in[0..from.carry_in], from.carry[0..from.carry_in]);
        self.in_end = from.carry_in;
        @memcpy(self.plain[0..from.carry_plain], from.carry[from.carry_in..][0..from.carry_plain]);
        self.plain_len = from.carry_plain;
        @memcpy(self.hs[0..n_hs], from.carry[from.carry_in + from.carry_plain ..]);
        self.hs_len = n_hs;
        self.hs_used = @max(self.hs_used, n_hs);
        from.drop(gpa);
    }

    /// Readies the connection for a new socket, keeping its buffers.
    pub fn reset(self: *Conn, fd: posix.socket_t) void {
        self.wipe();
        self.fd = fd;
        self.in_handshake = true;
        self.group = null;
        self.suite = null;
        self.retried = false;
        self.ccs_seen = false;
        self.skip_early = 0;
        self.sent_alert = null;
        self.peer_alert = null;
        self.eof = false;
        self.closed = false;
        self.empty = 0;
        self.key_updates = 0;
        self.asked_update = false;
        self.in_start = 0;
        self.in_end = 0;
        self.plain_pos = 0;
        self.plain_len = 0;
        self.hs_len = 0;
    }

    /// Runs the handshake before `deadline_ms`.
    pub fn handshake(self: *Conn, deadline_ms: i64) Error!void {
        self.run(deadline_ms) catch |e| return self.fatal(e);
        self.in_handshake = false;
    }

    /// Up to `out.len` bytes of application data; 0 once the client sent
    /// close_notify. A deadline already past reads what has arrived and no more,
    /// ending in error.Timeout when that is not a whole record.
    pub fn read(self: *Conn, out: []u8, deadline_ms: i64) Error!usize {
        if (self.closed) return error.Closed;
        return self.readApp(out, deadline_ms, deadline_ms) catch |e| return self.fatal(e);
    }

    /// What has arrived, up to `out.len` bytes, without waiting for more: error.Timeout
    /// when that is not a whole record. What a read must send (the answer to a
    /// KeyUpdate, vent's own past the read limit) gets until `send_deadline_ms`; a
    /// send that fails ends the connection, and this returns error.Closed.
    pub fn readAvailable(self: *Conn, out: []u8, send_deadline_ms: i64) Error!usize {
        if (self.closed) return error.Closed;
        return self.readApp(out, clock.ms(), send_deadline_ms) catch |e| {
            const r = self.fatal(e);
            return if (self.closed) error.Closed else r;
        };
    }

    /// The common name of the client's verified certificate; null when it sent none.
    pub fn peerName(self: *const Conn) ?[]const u8 {
        return if (self.peer_name_len == 0) null else self.peer_name_buf[0..self.peer_name_len];
    }

    /// Whether decrypted bytes wait to be read, so the socket need not be polled.
    pub fn pending(self: *const Conn) bool {
        return self.plain_pos < self.plain_len;
    }

    /// Sends `parts` as application data, packed into as few records as fit.
    pub fn write(self: *Conn, parts: []const []const u8, deadline_ms: i64) Error!void {
        if (self.closed) return error.Closed;
        var len: usize = 0;
        var buf: [schedule.max_plain]u8 = undefined;
        for (parts) |part| {
            var p = part;
            while (p.len > 0) {
                const n = @min(p.len, buf.len - len);
                @memcpy(buf[len..][0..n], p[0..n]);
                len += n;
                p = p[n..];
                if (len == buf.len) {
                    try self.sendRecord(.application_data, buf[0..len], deadline_ms);
                    len = 0;
                }
            }
        }
        if (len > 0) try self.sendRecord(.application_data, buf[0..len], deadline_ms);
    }

    /// Sends close_notify, best effort.
    pub fn close(self: *Conn) void {
        if (self.closed or self.sent_alert != null) return;
        self.sendAlert(.close_notify, 1, clock.ms() + 1000) catch {};
        self.closed = true;
    }

    fn fatal(self: *Conn, e: anyerror) Error {
        switch (e) {
            error.AlertReceived, error.Closed => {
                self.closed = true;
                return @errorCast(e);
            },
            error.Timeout => return error.Timeout,
            else => {},
        }
        const f: Fatal = inline for (@typeInfo(Fatal).error_set.?) |err| {
            if (e == @field(anyerror, err.name)) break @field(Fatal, err.name);
        } else error.Internal;
        const a = alertFor(f);
        self.sent_alert = a;
        self.sendAlert(a, 2, clock.ms() + 1000) catch {};
        self.closed = true;
        return error.AlertSent;
    }

    fn run(self: *Conn, deadline: i64) !void {
        const m1 = try self.nextHandshake(deadline);
        if (m1[0] != 1) return error.Unexpected;
        if (self.hs_len != m1.len) return error.Unexpected;
        var h = try hello.parse(m1[4..]);
        if (h.legacy_version <= 0x0300 or !h.tls13) return error.ProtocolVersion;
        if (h.early_data) self.skip_early = early_skip_max;
        const suite = for (schedule.preference) |s| {
            if (h.offersSuite(@intFromEnum(s))) break s;
        } else return error.HandshakeFailure;
        if (h.sig_algs.len == 0 or h.groups.len == 0 or !h.has_key_share) return error.MissingExtension;
        if (h.psk and !h.psk_modes) return error.MissingExtension;
        const ident = self.cfg.acquire();
        defer self.cfg.release(ident);
        if (!h.offersSig(@intFromEnum(ident.scheme))) return error.HandshakeFailure;
        if (!h.alpnOffers(alpn_http11)) return error.NoAlpn;
        const group = for (kex.preference) |g| {
            if (self.cfg.pq_only and !g.hybrid()) continue;
            if (h.offersGroup(@intFromEnum(g))) break g;
        } else return if (self.cfg.pq_only) error.InsufficientSecurity else error.HandshakeFailure;
        self.suite = suite;
        self.group = group;
        self.session = schedule.Any.init(suite);
        self.session.add(m1);
        const session_id = h.session_id;
        var sid_buf: [32]u8 = undefined;
        @memcpy(sid_buf[0..session_id.len], session_id);
        const sid = sid_buf[0..session_id.len];

        var share_buf: [kex.max_client_share]u8 = undefined;
        var share: []const u8 = undefined;
        if (h.share(@intFromEnum(group))) |s| {
            if (s.len > share_buf.len) return error.IllegalParameter;
            @memcpy(share_buf[0..s.len], s);
            share = share_buf[0..s.len];
            self.hsConsume(m1.len);
        } else {
            const first = h.fixed;
            self.hsConsume(m1.len);
            self.session.foldHello();
            var hrr_buf: [128]u8 = undefined;
            const hrr = try helloRetry(&hrr_buf, sid, suite, group);
            self.session.add(hrr);
            try self.sendPlain(.handshake, hrr, deadline);
            if (sid.len > 0) try self.sendPlain(.change_cipher_spec, &.{1}, deadline);
            self.retried = true;
            const m2 = try self.nextHandshake(deadline);
            if (m2[0] != 1) return error.Unexpected;
            if (self.hs_len != m2.len) return error.Unexpected;
            h = try hello.parse(m2[4..]);
            self.skip_early = 0;
            if (!h.tls13 or !h.offersSuite(@intFromEnum(suite)) or h.share_count != 1 or h.early_data or !std.mem.eql(u8, h.session_id, sid)) return error.IllegalParameter;
            if (!std.mem.eql(u8, &h.fixed, &first)) return error.IllegalParameter;
            if (!h.offersSig(@intFromEnum(ident.scheme)) or !h.offersGroup(@intFromEnum(group))) return error.IllegalParameter;
            if (h.psk and !h.psk_modes) return error.MissingExtension;
            const s = h.share(@intFromEnum(group)) orelse return error.IllegalParameter;
            if (s.len > share_buf.len) return error.IllegalParameter;
            if (!h.alpnOffers(alpn_http11)) return error.NoAlpn;
            @memcpy(share_buf[0..s.len], s);
            share = share_buf[0..s.len];
            self.session.add(m2);
            self.hsConsume(m2.len);
        }
        const alpn = h.alpn != null;

        var ans = kex.Answer{};
        try kex.answer(group, share, &ans);
        defer ans.wipe();
        var sh_buf: [256 + kex.max_share]u8 = undefined;
        const sh = try serverHello(&sh_buf, sid, suite, group, ans.share());
        self.session.add(sh);
        try self.sendPlain(.handshake, sh, deadline);
        if (sid.len > 0 and !self.retried) try self.sendPlain(.change_cipher_spec, &.{1}, deadline);
        switch (self.session) {
            inline else => |*s| s.handshake(ans.secret()),
        }

        var w = wire.Writer{ .buf = &self.flight };
        const ee = w.len;
        try w.int(u8, 8);
        const ee_len = try w.begin(u24);
        const exts = try w.begin(u16);
        if (alpn) {
            try w.int(u16, 16);
            const e = try w.begin(u16);
            const l = try w.begin(u16);
            try w.int(u8, alpn_http11.len);
            try w.put(alpn_http11);
            try w.end(u16, l);
            try w.end(u16, e);
        }
        try w.end(u16, exts);
        try w.end(u24, ee_len);
        if (self.cfg.client_ca != null) {
            try w.int(u8, 13);
            const cr = try w.begin(u24);
            try w.int(u8, 0);
            const cr_exts = try w.begin(u16);
            try w.int(u16, 13);
            const sa = try w.begin(u16);
            const sa_list = try w.begin(u16);
            for (peer.schemes) |scheme| try w.int(u16, scheme);
            try w.end(u16, sa_list);
            try w.end(u16, sa);
            try w.end(u16, cr_exts);
            try w.end(u24, cr);
        }
        try w.int(u8, 11);
        const cert_len = try w.begin(u24);
        try w.int(u8, 0);
        const list = try w.begin(u24);
        for (ident.chain) |der| {
            const c = try w.begin(u24);
            try w.put(der);
            try w.end(u24, c);
            try w.int(u16, 0);
        }
        try w.end(u24, list);
        try w.end(u24, cert_len);
        self.session.add(self.flight[ee..w.len]);

        var th_buf: [48]u8 = undefined;
        const th = self.session.hash(&th_buf);
        var content: [64 + 34 + 48]u8 = undefined;
        @memset(content[0..64], 0x20);
        @memcpy(content[64..][0..33], "TLS 1.3, server CertificateVerify");
        content[97] = 0;
        @memcpy(content[98..][0..th.len], th);
        var sig_buf: [identity.max_signature]u8 = undefined;
        const sig = ident.sign(content[0 .. 98 + th.len], &sig_buf) catch return error.Internal;
        const cv = w.len;
        try w.int(u8, 15);
        const cv_len = try w.begin(u24);
        try w.int(u16, @intFromEnum(ident.scheme));
        const sl = try w.begin(u16);
        try w.put(sig);
        try w.end(u16, sl);
        try w.end(u24, cv_len);
        self.session.add(self.flight[cv..w.len]);

        const fin = w.len;
        try w.int(u8, 20);
        switch (self.session) {
            inline else => |*s| {
                const verify = s.finished(s.s_hs);
                try w.int(u24, verify.len);
                try w.put(&verify);
            },
        }
        self.session.add(self.flight[fin..w.len]);

        var off: usize = 0;
        const flight = w.written();
        while (off < flight.len) {
            const n = @min(flight.len - off, schedule.max_plain);
            try self.sendRecord(.handshake, flight[off .. off + n], deadline);
            off += n;
        }

        switch (self.session) {
            inline else => |*s| {
                s.application();
                s.write = @TypeOf(s.*).keys(s.s_ap);
            },
        }
        if (self.cfg.client_ca) |ca| try self.clientAuth(ca, deadline);
        var expect_buf: [48]u8 = undefined;
        var expect: []const u8 = undefined;
        switch (self.session) {
            inline else => |*s| {
                const e = s.finished(s.c_hs);
                @memcpy(expect_buf[0..e.len], &e);
                expect = expect_buf[0..e.len];
            },
        }
        const cf = try self.nextHandshake(deadline);
        if (cf[0] != 20) return error.Unexpected;
        if (cf.len != 4 + expect.len) return error.Decode;
        if (!std.crypto.timing_safe.eql([48]u8, pad48(cf[4..]), pad48(expect))) return error.DecryptError;
        self.hsConsume(cf.len);
        if (self.hs_len != 0) return error.Unexpected;
        switch (self.session) {
            inline else => |*s| {
                s.read = @TypeOf(s.*).keys(s.c_ap);
                inline for (.{ &s.handshake_secret, &s.master_secret, &s.c_hs, &s.s_hs }) |secret| std.crypto.secureZero(u8, secret);
            },
        }
    }

    /// Reads the client's Certificate and, when it is not empty, its
    /// CertificateVerify (RFC 8446 §4.4.2-4.4.3), adding both to the transcript.
    fn clientAuth(self: *Conn, ca: *const std.crypto.Certificate.Bundle, deadline: i64) !void {
        const cm = try self.nextHandshake(deadline);
        if (cm[0] != 11) return error.Unexpected;
        var r = wire.Reader{ .buf = cm[4..] };
        if ((try r.vec(u8)).len != 0) return error.IllegalParameter;
        var list = wire.Reader{ .buf = try r.vec(u24) };
        if (!r.done()) return error.Decode;
        var ders: [peer.max_depth][]const u8 = undefined;
        var n: usize = 0;
        while (!list.done()) {
            const d = try list.vec(u24);
            _ = try list.vec(u16);
            if (d.len == 0) return error.Decode;
            if (n == ders.len) return error.BadCertificate;
            ders[n] = d;
            n += 1;
        }
        if (n == 0) {
            self.session.add(cm);
            self.hsConsume(cm.len);
            return;
        }
        const leaf = try peer.verifyChain(ca, ders[0..n], std.time.timestamp());
        const name = peer.name(leaf);
        if (name.len == 0 or name.len > self.peer_name_buf.len or ders[0].len > self.peer_leaf.len) return error.BadCertificate;
        @memcpy(self.peer_name_buf[0..name.len], name);
        @memcpy(self.peer_leaf[0..ders[0].len], ders[0]);
        const leaf_len = ders[0].len;
        self.session.add(cm);
        self.hsConsume(cm.len);

        const vm = try self.nextHandshake(deadline);
        if (vm[0] != 15) return error.Unexpected;
        var vr = wire.Reader{ .buf = vm[4..] };
        const scheme = try vr.int(u16);
        const sig = try vr.vec(u16);
        if (!vr.done()) return error.Decode;
        if (std.mem.indexOfScalar(u16, &peer.schemes, scheme) == null) return error.IllegalParameter;
        var th_buf: [48]u8 = undefined;
        const th = self.session.hash(&th_buf);
        var content: [64 + 34 + 48]u8 = undefined;
        @memset(content[0..64], 0x20);
        @memcpy(content[64..][0..33], "TLS 1.3, client CertificateVerify");
        content[97] = 0;
        @memcpy(content[98..][0..th.len], th);
        const kept = x509.parse(self.peer_leaf[0..leaf_len]) orelse return error.BadCertificate;
        try peer.verifySignature(kept, scheme, sig, content[0 .. 98 + th.len]);
        self.session.add(vm);
        self.hsConsume(vm.len);
        self.peer_name_len = name.len;
    }

    fn readApp(self: *Conn, out: []u8, deadline: i64, send_deadline: i64) !usize {
        while (true) {
            if (self.plain_pos < self.plain_len) {
                const n = @min(out.len, self.plain_len - self.plain_pos);
                @memcpy(out[0..n], self.plain[self.plain_pos..][0..n]);
                self.plain_pos += n;
                return n;
            }
            if (self.eof) return 0;
            const rec = try self.nextRecord(deadline);
            if (rec.inner == .alert) {
                try self.onAlert(rec.plain);
                if (self.hs_len > 0) return error.Unexpected;
                continue;
            }
            if (self.hs_len > 0 and rec.inner != .handshake) return error.Unexpected;
            switch (rec.inner) {
                .application_data => {
                    if (rec.plain.len == 0) {
                        try self.countEmpty();
                    } else {
                        self.empty = 0;
                        self.plain_pos = @intFromPtr(rec.plain.ptr) - @intFromPtr(&self.plain);
                        self.plain_len = self.plain_pos + rec.plain.len;
                    }
                },
                .handshake => {
                    if (rec.plain.len == 0) return error.Unexpected;
                    try self.hsAppend(rec.plain);
                    if (self.hs[0] != 24) return error.Unexpected;
                    while (self.hs_len >= 4) {
                        const len: usize = std.mem.readInt(u24, self.hs[1..4], .big);
                        if (len != 1) return error.Decode;
                        if (self.hs_len < 4 + len) break;
                        const msg = self.hs[0 .. 4 + len];
                        if (msg[4] > 1) return error.IllegalParameter;
                        const request = msg[4] == 1;
                        self.hsConsume(4 + len);
                        if (self.hs_len != 0) return error.Unexpected;
                        self.key_updates += 1;
                        if (self.key_updates > max_key_updates) return error.Unexpected;
                        try self.keyUpdate(request, send_deadline);
                    }
                },
                else => return error.Unexpected,
            }
            try self.readLimits(send_deadline);
        }
    }

    /// Asks the client for a new key once it sealed `rekey_after` records under its
    /// current one, and ends the connection at `read_limit`.
    fn readLimits(self: *Conn, deadline: i64) !void {
        const seq = switch (self.session) {
            inline else => |*s| s.read.?.seq,
        };
        if (seq >= read_limit) return error.Unexpected;
        if (seq < rekey_after or self.asked_update) return;
        self.asked_update = true;
        try self.sendRecord(.handshake, &.{ 24, 0, 0, 1, 1 }, deadline);
        switch (self.session) {
            inline else => |*s| {
                const S = @TypeOf(s.*);
                s.s_ap = S.next(s.s_ap);
                s.write = S.keys(s.s_ap);
            },
        }
    }

    fn keyUpdate(self: *Conn, request: bool, deadline: i64) !void {
        switch (self.session) {
            inline else => |*s| {
                const S = @TypeOf(s.*);
                s.c_ap = S.next(s.c_ap);
                s.read = S.keys(s.c_ap);
            },
        }
        self.asked_update = false;
        if (!request) return;
        try self.sendRecord(.handshake, &.{ 24, 0, 0, 1, 0 }, deadline);
        switch (self.session) {
            inline else => |*s| {
                const S = @TypeOf(s.*);
                s.s_ap = S.next(s.s_ap);
                s.write = S.keys(s.s_ap);
            },
        }
    }

    fn onAlert(self: *Conn, body: []const u8) !void {
        if (body.len == 0) return error.Unexpected;
        if (body.len != 2) return error.Decode;
        switch (body[1]) {
            @intFromEnum(Alert.close_notify) => {
                self.eof = true;
            },
            @intFromEnum(Alert.user_canceled) => try self.countEmpty(),
            else => {
                self.peer_alert = body[1];
                return error.AlertReceived;
            },
        }
    }

    fn countEmpty(self: *Conn) !void {
        self.empty += 1;
        if (self.empty > max_empty) return error.Unexpected;
    }

    /// The next whole handshake message, header included; it stays in `hs` until
    /// `hsConsume`.
    fn nextHandshake(self: *Conn, deadline: i64) ![]const u8 {
        while (true) {
            if (self.hs_len >= 4) {
                const len: usize = std.mem.readInt(u24, self.hs[1..4], .big);
                if (4 + len > hs_max) return error.Decode;
                if (self.hs_len >= 4 + len) return self.hs[0 .. 4 + len];
            }
            const rec = try self.nextRecord(deadline);
            if (rec.inner == .alert) {
                try self.onAlert(rec.plain);
                if (self.eof) return error.Closed;
                if (self.hs_len > 0) return error.Unexpected;
                continue;
            }
            if (self.hs_len > 0 and rec.inner != .handshake) return error.Unexpected;
            switch (rec.inner) {
                .handshake => {
                    if (rec.plain.len == 0) return error.Unexpected;
                    try self.hsAppend(rec.plain);
                },
                .change_cipher_spec => {
                    if (self.ccs_seen) return error.Unexpected;
                    self.ccs_seen = true;
                },
                else => return error.Unexpected,
            }
        }
    }

    fn hsAppend(self: *Conn, bytes: []const u8) !void {
        if (hs_max - self.hs_len < bytes.len) return error.Decode;
        @memcpy(self.hs[self.hs_len..][0..bytes.len], bytes);
        self.hs_len += bytes.len;
        self.hs_used = @max(self.hs_used, self.hs_len);
    }

    fn hsConsume(self: *Conn, n: usize) void {
        std.mem.copyForwards(u8, self.hs[0 .. self.hs_len - n], self.hs[n..self.hs_len]);
        self.hs_len -= n;
    }

    const Record = struct { inner: schedule.ContentType, plain: []u8 };

    /// The next record, opened when read keys are in place. A plaintext record is
    /// returned in place, in `in`; it holds until the next call.
    fn nextRecord(self: *Conn, deadline: i64) !Record {
        while (true) {
            if (try self.nextRecordOrSkip(deadline)) |r| return r;
        }
    }

    /// The next record, or null for one of the client's 0-RTT records, skipped.
    fn nextRecordOrSkip(self: *Conn, deadline: i64) !?Record {
        while (self.in_end - self.in_start < schedule.header_len) try self.fill(deadline);
        const hdr = self.in[self.in_start..][0..schedule.header_len];
        const ctype: schedule.ContentType = @enumFromInt(hdr[0]);
        const len = std.mem.readInt(u16, hdr[3..5], .big);
        const encrypted = self.readKeys();
        switch (ctype) {
            .application_data => {
                if (len > schedule.max_cipher) return error.RecordOverflow;
                if (!encrypted) {
                    if (!self.skippable(len)) return error.Unexpected;
                    try self.skipRecord(len, deadline);
                    return null;
                }
            },
            .handshake => if (encrypted) return error.Unexpected,
            .alert => if (!self.in_handshake) return error.Unexpected,
            .change_cipher_spec => if (!self.in_handshake or self.session_none()) return error.Unexpected,
            _ => return error.Unexpected,
        }
        if (ctype != .application_data and len > schedule.max_plain) return error.RecordOverflow;
        while (self.in_end - self.in_start < schedule.header_len + len) try self.fill(deadline);
        const start = self.in_start;
        self.in_start += schedule.header_len + len;
        const body = self.in[start + schedule.header_len .. start + schedule.header_len + len];
        if (ctype == .change_cipher_spec) {
            if (len != 1 or body[0] != 1) return error.Unexpected;
            return .{ .inner = .change_cipher_spec, .plain = body };
        }
        if (ctype != .application_data) return .{ .inner = ctype, .plain = body };
        const header = self.in[start..][0..schedule.header_len].*;
        const opened = switch (self.session) {
            inline else => |*s| blk: {
                if (body.len > schedule.max_plain + 1 + @TypeOf(s.*).tag_len) return error.RecordOverflow;
                const o = (&s.read.?).open(&header, body, &self.plain) catch |e| {
                    if (e == error.BadRecordMac and self.in_handshake and self.skippable(len)) {
                        self.skip_early -= len;
                        return null;
                    }
                    return switch (e) {
                        error.BadRecordMac => error.BadRecordMac,
                        error.UnexpectedMessage => error.Unexpected,
                    };
                };
                break :blk Record{ .inner = o.inner, .plain = o.plain };
            },
        };
        self.skip_early = 0;
        if (opened.plain.len > schedule.max_plain) return error.RecordOverflow;
        if (opened.inner == .change_cipher_spec) return error.Unexpected;
        return opened;
    }

    /// Whether a record of `len` bytes may be skipped as 0-RTT data: the client
    /// offered early_data, the budget holds the record, it is not empty, and no
    /// handshake message is half read.
    fn skippable(self: *const Conn, len: u16) bool {
        return self.skip_early > 0 and len > 0 and self.skip_early >= len and self.hs_len == 0;
    }

    /// Drops a record of `len` bytes after its header, counting it against the
    /// 0-RTT budget.
    fn skipRecord(self: *Conn, len: u16, deadline: i64) !void {
        while (self.in_end - self.in_start < schedule.header_len + len) try self.fill(deadline);
        self.in_start += schedule.header_len + len;
        self.skip_early -= len;
    }

    fn session_none(self: *const Conn) bool {
        return self.suite == null;
    }

    fn readKeys(self: *Conn) bool {
        if (self.suite == null) return false;
        return switch (self.session) {
            inline else => |*s| s.read != null,
        };
    }

    fn writeKeys(self: *Conn) bool {
        if (self.suite == null) return false;
        return switch (self.session) {
            inline else => |*s| s.write != null,
        };
    }

    fn fill(self: *Conn, deadline: i64) !void {
        if (self.in_start > 0 and (self.in_start == self.in_end or self.in.len - self.in_end < record_max)) {
            const n = self.in_end - self.in_start;
            std.mem.copyForwards(u8, self.in[0..n], self.in[self.in_start..self.in_end]);
            self.in_start = 0;
            self.in_end = n;
        }
        if (self.in_end == self.in.len) return error.RecordOverflow;
        while (true) {
            if (self.stop) |s| if (s.load(.acquire)) return error.Timeout;
            const n = posix.recv(self.fd, self.in[self.in_end..], posix.MSG.DONTWAIT) catch |e| switch (e) {
                error.WouldBlock => {
                    const left = deadline - clock.ms();
                    if (left <= 0) return error.Timeout;
                    var fds = [_]posix.pollfd{.{ .fd = self.fd, .events = posix.POLL.IN, .revents = 0 }};
                    _ = posix.poll(&fds, @intCast(@min(left, poll_slice_ms))) catch return error.Closed;
                    continue;
                },
                else => return error.Closed,
            };
            if (n == 0) return error.Closed;
            self.in_end += n;
            return;
        }
    }

    fn sendPlain(self: *Conn, ctype: schedule.ContentType, body: []const u8, deadline: i64) !void {
        var hdr = [_]u8{ @intFromEnum(ctype), 3, 3, 0, 0 };
        std.mem.writeInt(u16, hdr[3..5], @intCast(body.len), .big);
        try self.sendAll(&hdr, true, deadline);
        try self.sendAll(body, false, deadline);
    }

    fn sendRecord(self: *Conn, inner: schedule.ContentType, plain: []const u8, deadline: i64) !void {
        if (!self.in_handshake and inner == .application_data and self.writeSeq() >= rekey_after) {
            try self.sendRecord(.handshake, &.{ 24, 0, 0, 1, 0 }, deadline);
            switch (self.session) {
                inline else => |*s| {
                    const S = @TypeOf(s.*);
                    s.s_ap = S.next(s.s_ap);
                    s.write = S.keys(s.s_ap);
                },
            }
        }
        const rec = switch (self.session) {
            inline else => |*s| (&s.write.?).seal(&self.out, &self.scratch, inner, plain),
        };
        try self.sendAll(rec, false, deadline);
    }

    fn writeSeq(self: *Conn) u64 {
        return switch (self.session) {
            inline else => |*s| s.write.?.seq,
        };
    }

    fn sendAlert(self: *Conn, a: Alert, level: u8, deadline: i64) !void {
        const body = [_]u8{ level, @intFromEnum(a) };
        if (self.writeKeys()) return self.sendRecord(.alert, &body, deadline);
        return self.sendPlain(.alert, &body, deadline);
    }

    /// Sends all of `bytes`; a failure part way closes the connection, as the
    /// record stream can no longer be resumed.
    fn sendAll(self: *Conn, bytes: []const u8, more: bool, deadline: i64) !void {
        errdefer self.closed = true;
        var off: usize = 0;
        const flags: u32 = posix.MSG.NOSIGNAL | posix.MSG.DONTWAIT | (if (more) @as(u32, posix.MSG.MORE) else 0);
        while (off < bytes.len) {
            const n = posix.send(self.fd, bytes[off..], flags) catch |e| switch (e) {
                error.WouldBlock => {
                    const left = deadline - clock.ms();
                    if (left <= 0) return error.Timeout;
                    var fds = [_]posix.pollfd{.{ .fd = self.fd, .events = posix.POLL.OUT, .revents = 0 }};
                    _ = posix.poll(&fds, @intCast(@min(left, poll_slice_ms))) catch return error.Closed;
                    continue;
                },
                else => return error.Closed,
            };
            off += n;
        }
    }
};

fn pad48(s: []const u8) [48]u8 {
    var out = [_]u8{0} ** 48;
    @memcpy(out[0..@min(s.len, 48)], s[0..@min(s.len, 48)]);
    return out;
}

fn serverHello(buf: []u8, sid: []const u8, suite: schedule.Suite, group: kex.Group, share: []const u8) ![]const u8 {
    var random: [32]u8 = undefined;
    std.crypto.random.bytes(&random);
    return helloMsg(buf, &random, sid, suite, group, share);
}

fn helloRetry(buf: []u8, sid: []const u8, suite: schedule.Suite, group: kex.Group) ![]const u8 {
    return helloMsg(buf, &std.crypto.tls.hello_retry_request_sequence, sid, suite, group, null);
}

/// A ServerHello, or with no `share` a HelloRetryRequest asking for `group`.
fn helloMsg(buf: []u8, random: *const [32]u8, sid: []const u8, suite: schedule.Suite, group: kex.Group, share: ?[]const u8) ![]const u8 {
    var w = wire.Writer{ .buf = buf };
    try w.int(u8, 2);
    const len = try w.begin(u24);
    try w.int(u16, 0x0303);
    try w.put(random);
    try w.int(u8, @intCast(sid.len));
    try w.put(sid);
    try w.int(u16, @intFromEnum(suite));
    try w.int(u8, 0);
    const exts = try w.begin(u16);
    try w.put(&.{ 0, 43, 0, 2, 3, 4 });
    try w.int(u16, 51);
    const ks = try w.begin(u16);
    try w.int(u16, @intFromEnum(group));
    if (share) |s| {
        const sl = try w.begin(u16);
        try w.put(s);
        try w.end(u16, sl);
    }
    try w.end(u16, ks);
    try w.end(u16, exts);
    try w.end(u24, len);
    return w.written();
}

const TestServer = struct {
    cfg: Config,
    conn: *Conn,
    got: [64]u8 = undefined,
    got_len: usize = 0,
    err: ?anyerror = null,
    eof_seen: bool = false,

    fn serve(self: *TestServer, listen_fd: posix.socket_t) void {
        const fd = posix.accept(listen_fd, null, null, posix.SOCK.CLOEXEC) catch |e| {
            self.err = e;
            return;
        };
        defer posix.close(fd);
        self.conn.reset(fd);
        const deadline = clock.ms() + 10_000;
        self.conn.handshake(deadline) catch |e| {
            self.err = e;
            return;
        };
        self.got_len = self.conn.read(&self.got, deadline) catch |e| {
            self.err = e;
            return;
        };
        self.conn.write(&.{ "pong:", self.got[0..self.got_len] }, deadline) catch |e| {
            self.err = e;
            return;
        };
        var rest: [16]u8 = undefined;
        const n = self.conn.read(&rest, deadline) catch |e| {
            self.err = e;
            return;
        };
        self.eof_seen = n == 0;
        self.conn.close();
    }
};

fn stdClientRoundTrip(cert: []const u8, key: []const u8, pq_only: bool) !void {
    const gpa = std.testing.allocator;
    var why = identity.Refusal{};
    var id = identity.load(gpa, cert, key, &why) catch |e| {
        std.debug.print("identity: {s}\n", .{why.msg});
        return e;
    };
    defer id.deinit();
    const conn = try gpa.create(Conn);
    defer gpa.destroy(conn);
    var ts = TestServer{ .cfg = .init(&id, pq_only), .conn = conn };
    conn.* = .{ .cfg = &ts.cfg };

    const addr = try std.net.Address.parseIp("127.0.0.1", 0);
    var listener = try addr.listen(.{});
    defer listener.deinit();
    const t = try std.Thread.spawn(.{}, TestServer.serve, .{ &ts, listener.stream.handle });
    var joined = false;
    defer if (!joined) t.join();

    const stream = try std.net.tcpConnectToAddress(listener.listen_address);
    defer stream.close();
    errdefer if (ts.err) |e| std.debug.print("server side: {s} (sent alert {?}, peer alert {?})\n", .{ @errorName(e), conn.sent_alert, conn.peer_alert });
    var rbuf: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
    var wbuf: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
    var sr = stream.reader(&rbuf);
    var sw = stream.writer(&wbuf);
    var crb: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
    var cwb: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
    var client = try std.crypto.tls.Client.init(sr.interface(), &sw.interface, .{
        .host = .no_verification,
        .ca = .no_verification,
        .read_buffer = &crb,
        .write_buffer = &cwb,
    });
    try client.writer.writeAll("ping");
    try client.writer.flush();
    try sw.interface.flush();
    var buf: [64]u8 = undefined;
    const n = try client.reader.readSliceShort(buf[0.."pong:ping".len]);
    try std.testing.expectEqualStrings("pong:ping", buf[0..n]);
    try client.end();
    try sw.interface.flush();
    t.join();
    joined = true;
    if (ts.err) |e| return e;
    try std.testing.expectEqualStrings("ping", ts.got[0..ts.got_len]);
    try std.testing.expect(ts.eof_seen);
    try std.testing.expectEqual(kex.Group.x25519_mlkem768, conn.group.?);
    try std.testing.expectEqual(schedule.Suite.aes_256_gcm_sha384, conn.suite.?);
    switch (conn.session) {
        inline else => |*s| inline for (.{ &s.handshake_secret, &s.master_secret, &s.c_hs, &s.s_hs }) |secret| try std.testing.expect(std.mem.allEqual(u8, secret, 0)),
    }
    conn.wipe();
    try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&conn.session), 0));
}

/// Answers two requests on one client's connection, the second from a second
/// `Conn` that took the first's saved state, as another worker would.
const Handoff = struct {
    cfg: Config,
    a: *Conn,
    b: *Conn,
    err: ?anyerror = null,
    idle_seen: bool = false,
    zeroed: bool = false,

    fn serve(self: *Handoff, listen_fd: posix.socket_t) void {
        self.run(listen_fd) catch |e| {
            self.err = e;
        };
    }

    fn run(self: *Handoff, listen_fd: posix.socket_t) !void {
        const fd = try posix.accept(listen_fd, null, null, posix.SOCK.CLOEXEC);
        defer posix.close(fd);
        self.a.reset(fd);
        try self.a.handshake(clock.ms() + 5000);
        var buf: [64]u8 = undefined;
        const n = try self.a.read(&buf, clock.ms() + 5000);
        try self.a.write(&.{ "one:", buf[0..n] }, clock.ms() + 5000);
        self.idle_seen = self.a.idle();
        var saved = Saved{};
        @memset(self.a.peer_name_buf[0..], 'x');
        try self.a.save(&saved, std.testing.allocator);
        self.zeroed = std.mem.allEqual(u8, std.mem.asBytes(&self.a.session), 0) and std.mem.allEqual(u8, &self.a.plain, 0) and
            std.mem.allEqual(u8, &self.a.scratch, 0) and std.mem.allEqual(u8, &saved.peer_name_buf, 0);
        self.b.restore(&saved, fd, std.testing.allocator);
        const m = try self.b.read(&buf, clock.ms() + 5000);
        try self.b.write(&.{ "two:", buf[0..m] }, clock.ms() + 5000);
        self.b.close();
    }
};

test "server: an idle connection's state moves to another Conn and serves on" {
    const gpa = std.testing.allocator;
    var why = identity.Refusal{};
    var id = try identity.load(gpa, "tests/tls/p256.crt", "tests/tls/p256.key", &why);
    defer id.deinit();
    const a = try gpa.create(Conn);
    defer gpa.destroy(a);
    const b = try gpa.create(Conn);
    defer gpa.destroy(b);
    var ho = Handoff{ .cfg = .init(&id, false), .a = a, .b = b };
    a.* = .{ .cfg = &ho.cfg };
    b.* = .{ .cfg = &ho.cfg };
    const addr = try std.net.Address.parseIp("127.0.0.1", 0);
    var listener = try addr.listen(.{});
    defer listener.deinit();
    const t = try std.Thread.spawn(.{}, Handoff.serve, .{ &ho, listener.stream.handle });
    var joined = false;
    defer if (!joined) t.join();
    const stream = try std.net.tcpConnectToAddress(listener.listen_address);
    defer stream.close();
    var rbuf: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
    var wbuf: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
    var sr = stream.reader(&rbuf);
    var sw = stream.writer(&wbuf);
    var crb: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
    var cwb: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
    var client = try std.crypto.tls.Client.init(sr.interface(), &sw.interface, .{ .host = .no_verification, .ca = .no_verification, .read_buffer = &crb, .write_buffer = &cwb });
    var got: [64]u8 = undefined;
    try client.writer.writeAll("first");
    try client.writer.flush();
    try sw.interface.flush();
    try std.testing.expectEqualStrings("one:first", got[0..try client.reader.readSliceShort(got[0.."one:first".len])]);
    try client.writer.writeAll("second");
    try client.writer.flush();
    try sw.interface.flush();
    try std.testing.expectEqualStrings("two:second", got[0..try client.reader.readSliceShort(got[0.."two:second".len])]);
    t.join();
    joined = true;
    if (ho.err) |e| return e;
    try std.testing.expect(ho.idle_seen);
    try std.testing.expect(ho.zeroed);
    a.wipe();
    b.wipe();
}

test "server: Zig std's TLS client completes a hybrid post-quantum handshake (ECDSA keys: std 0.15.2's client cannot verify Ed25519)" {
    try stdClientRoundTrip("tests/tls/p256.crt", "tests/tls/p256.key", false);
    try stdClientRoundTrip("tests/tls/p384.crt", "tests/tls/p384.key", true);
    try stdClientRoundTrip("tests/tls/chain.crt", "tests/tls/leaf.key", false);
}

/// Runs one handshake on a fresh connection; the error it ends in, if any.
const HandshakeOnly = struct {
    cfg: Config,
    conn: *Conn,
    err: ?anyerror = null,

    fn serve(self: *HandshakeOnly, listen_fd: posix.socket_t) void {
        const fd = posix.accept(listen_fd, null, null, posix.SOCK.CLOEXEC) catch |e| {
            self.err = e;
            return;
        };
        defer posix.close(fd);
        self.conn.reset(fd);
        self.conn.handshake(clock.ms() + 5000) catch |e| {
            self.err = e;
        };
    }
};

/// Sends `bytes` to a fresh connection and returns the alert vent answered with
/// in plaintext, or null when it closed without one.
fn plainAlertFor(bytes: []const u8) !?u8 {
    const gpa = std.testing.allocator;
    var why = identity.Refusal{};
    var id = try identity.load(gpa, "tests/tls/p256.crt", "tests/tls/p256.key", &why);
    defer id.deinit();
    const conn = try gpa.create(Conn);
    defer gpa.destroy(conn);
    var hs = HandshakeOnly{ .cfg = .init(&id, false), .conn = conn };
    conn.* = .{ .cfg = &hs.cfg };
    const addr = try std.net.Address.parseIp("127.0.0.1", 0);
    var listener = try addr.listen(.{});
    defer listener.deinit();
    const t = try std.Thread.spawn(.{}, HandshakeOnly.serve, .{ &hs, listener.stream.handle });
    defer t.join();
    const s = try std.net.tcpConnectToAddress(listener.listen_address);
    defer s.close();
    try s.writeAll(bytes);
    var got: [7]u8 = undefined;
    var n: usize = 0;
    while (n < got.len) {
        const k = try posix.read(s.handle, got[n..]);
        if (k == 0) break;
        n += k;
    }
    if (n < 7 or got[0] != 21) return null;
    return got[6];
}

/// A ClientHello record offering TLS 1.3, AES-256-GCM, ECDSA P-256, `group`, and a
/// key share of `share_len` bytes for it.
fn craftedHello(buf: []u8, group: u16, share_len: usize, with_key_share: bool) ![]const u8 {
    var w = wire.Writer{ .buf = buf };
    try w.int(u8, 22);
    try w.int(u16, 0x0303);
    const rec = try w.begin(u16);
    try w.int(u8, 1);
    const msg = try w.begin(u24);
    try w.int(u16, 0x0303);
    try w.put(&([_]u8{7} ** 32));
    try w.int(u8, 0);
    try w.put(&.{ 0, 2, 0x13, 0x02, 1, 0 });
    const exts = try w.begin(u16);
    try w.put(&.{ 0, 43, 0, 3, 2, 3, 4 });
    try w.put(&.{ 0, 13, 0, 4, 0, 2, 4, 3 });
    try w.put(&.{ 0, 10, 0, 4, 0, 2 });
    try w.int(u16, group);
    if (with_key_share) {
        try w.int(u16, 51);
        const ext = try w.begin(u16);
        const list = try w.begin(u16);
        try w.int(u16, group);
        const ks = try w.begin(u16);
        for (0..share_len) |i| try w.int(u8, @truncate(i));
        try w.end(u16, ks);
        try w.end(u16, list);
        try w.end(u16, ext);
    }
    try w.end(u16, exts);
    try w.end(u24, msg);
    try w.end(u16, rec);
    return w.written();
}

test "server: a key share longer than any group's is refused before it is copied" {
    var buf: [8192]u8 = undefined;
    try std.testing.expectEqual(@as(?u8, @intFromEnum(Alert.illegal_parameter)), try plainAlertFor(try craftedHello(&buf, 0x11ec, 4096, true)));
    try std.testing.expectEqual(@as(?u8, @intFromEnum(Alert.illegal_parameter)), try plainAlertFor(try craftedHello(&buf, 0x001d, 1666, true)));
}

test "server: a handshake length near 2^24 is refused as decode_error, not wrapped" {
    try std.testing.expectEqual(@as(?u8, @intFromEnum(Alert.decode_error)), try plainAlertFor(&.{ 0x16, 0x03, 0x03, 0x00, 0x04, 0x01, 0xff, 0xff, 0xfd }));
}

test "server: supported_groups without key_share, and PSK without its modes, are missing_extension" {
    var buf: [8192]u8 = undefined;
    try std.testing.expectEqual(@as(?u8, @intFromEnum(Alert.missing_extension)), try plainAlertFor(try craftedHello(&buf, 0x001d, 0, false)));
}

/// A finished handshake whose client side is then driven by hand: std's client
/// runs the handshake and logs its traffic secrets (NSS key log), after which the
/// test seals and opens records itself, so it can send what no client would.
const Raw = struct {
    const S = schedule.Session(std.crypto.aead.aes_gcm.Aes256Gcm, std.crypto.hash.sha2.Sha384);

    stream: std.net.Stream,
    c_secret: [48]u8,
    c: S.T,
    s_secret: [48]u8,
    s: S.T,
    in: [record_max]u8 = undefined,
    in_len: usize = 0,

    fn secretFrom(log: []const u8, label: []const u8) ![48]u8 {
        var lines = std.mem.splitScalar(u8, log, '\n');
        while (lines.next()) |l| {
            if (!std.mem.startsWith(u8, l, label) or l.len <= label.len or l[label.len] != ' ') continue;
            const hex = l[std.mem.lastIndexOfScalar(u8, l, ' ').? + 1 ..];
            var out: [48]u8 = undefined;
            _ = try std.fmt.hexToBytes(&out, hex);
            return out;
        }
        return error.NoSecret;
    }

    fn open(gpa: std.mem.Allocator, port: u16) !*Raw {
        const r = try gpa.create(Raw);
        errdefer gpa.destroy(r);
        r.* = .{ .stream = try std.net.tcpConnectToAddress(try std.net.Address.parseIp("127.0.0.1", port)), .c_secret = undefined, .c = undefined, .s_secret = undefined, .s = undefined };
        errdefer r.stream.close();
        const Tls = std.crypto.tls.Client;
        const bufs = try gpa.alloc(u8, 4 * Tls.min_buffer_len);
        defer gpa.free(bufs);
        var sr = r.stream.reader(bufs[0..Tls.min_buffer_len]);
        var sw = r.stream.writer(bufs[Tls.min_buffer_len .. 2 * Tls.min_buffer_len]);
        var aw = std.Io.Writer.Allocating.init(gpa);
        defer aw.deinit();
        var key_log = Tls.SslKeyLog{ .client_key_seq = 0, .server_key_seq = 0, .client_random = undefined, .writer = &aw.writer };
        _ = try Tls.init(sr.interface(), &sw.interface, .{
            .host = .no_verification,
            .ca = .no_verification,
            .read_buffer = bufs[2 * Tls.min_buffer_len .. 3 * Tls.min_buffer_len],
            .write_buffer = bufs[3 * Tls.min_buffer_len ..],
            .ssl_key_log = &key_log,
        });
        try sw.interface.flush();
        r.c_secret = try secretFrom(aw.written(), "CLIENT_TRAFFIC_SECRET_0");
        r.s_secret = try secretFrom(aw.written(), "SERVER_TRAFFIC_SECRET_0");
        r.c = S.keys(r.c_secret);
        r.s = S.keys(r.s_secret);
        const tv = posix.timeval{ .sec = 3, .usec = 0 };
        try posix.setsockopt(r.stream.handle, posix.SOL.SOCKET, posix.SO.RCVTIMEO, std.mem.asBytes(&tv));
        return r;
    }

    fn close(self: *Raw, gpa: std.mem.Allocator) void {
        self.stream.close();
        gpa.destroy(self);
    }

    fn send(self: *Raw, inner: schedule.ContentType, plain: []const u8) !void {
        var out: [record_max]u8 = undefined;
        var scratch: [schedule.max_plain + 1]u8 = undefined;
        try self.stream.writeAll(self.c.seal(&out, &scratch, inner, plain));
    }

    /// The client's next key, after it sent a KeyUpdate.
    fn nextClientKey(self: *Raw) void {
        self.c_secret = S.next(self.c_secret);
        self.c = S.keys(self.c_secret);
    }

    fn nextServerKey(self: *Raw) void {
        self.s_secret = S.next(self.s_secret);
        self.s = S.keys(self.s_secret);
    }

    const Rec = struct { inner: schedule.ContentType, plain: []const u8 };

    /// The next record from the server, opened; null when it closed or went quiet.
    fn recv(self: *Raw, out: []u8) !?Rec {
        while (true) {
            if (self.in_len >= 5) {
                const len = std.mem.readInt(u16, self.in[3..5], .big);
                if (self.in_len >= 5 + len) {
                    const hdr = self.in[0..5].*;
                    const got = try self.s.open(&hdr, self.in[5 .. 5 + len], out);
                    const used = 5 + len;
                    std.mem.copyForwards(u8, self.in[0 .. self.in_len - used], self.in[used..self.in_len]);
                    self.in_len -= used;
                    return .{ .inner = got.inner, .plain = got.plain };
                }
            }
            const n = posix.read(self.stream.handle, self.in[self.in_len..]) catch return null;
            if (n == 0) return null;
            self.in_len += n;
        }
    }

    /// The fatal alert the server answered with, if any.
    fn alert(self: *Raw) !?u8 {
        var buf: [record_max]u8 = undefined;
        while (try self.recv(&buf)) |rec| {
            if (rec.inner == .alert and rec.plain.len == 2) return rec.plain[1];
        }
        return null;
    }
};

/// A server that completes the handshake, then reads until the connection ends;
/// with `start_seq` set it instead writes three records from that sequence number.
const ReadLoop = struct {
    cfg: Config,
    conn: *Conn,
    start_seq: ?u64 = null,
    read_seq: ?u64 = null,

    fn serve(self: *ReadLoop, listen_fd: posix.socket_t) void {
        const fd = posix.accept(listen_fd, null, null, posix.SOCK.CLOEXEC) catch return;
        defer posix.close(fd);
        self.conn.reset(fd);
        const deadline = clock.ms() + 10_000;
        self.conn.handshake(deadline) catch return;
        if (self.read_seq) |seq| switch (self.conn.session) {
            inline else => |*s| s.read.?.seq = seq,
        };
        if (self.start_seq) |seq| {
            switch (self.conn.session) {
                inline else => |*s| s.write.?.seq = seq,
            }
            for ([_][]const u8{ "a", "b", "c" }) |part| self.conn.write(&.{part}, deadline) catch return;
            self.conn.close();
            return;
        }
        var buf: [4096]u8 = undefined;
        while (true) {
            const n = self.conn.read(&buf, deadline) catch return;
            if (n == 0) return;
        }
    }
};

const RawCase = struct {
    gpa: std.mem.Allocator,
    id: identity.Identity,
    conn: *Conn,
    rl: ReadLoop,
    listener: std.net.Server,
    thread: std.Thread,
    raw: *Raw,

    fn start(gpa: std.mem.Allocator, start_seq: ?u64) !*RawCase {
        return startWith(gpa, start_seq, null);
    }

    fn startWith(gpa: std.mem.Allocator, start_seq: ?u64, read_seq: ?u64) !*RawCase {
        const c = try gpa.create(RawCase);
        errdefer gpa.destroy(c);
        c.gpa = gpa;
        var why = identity.Refusal{};
        c.id = try identity.load(gpa, "tests/tls/p256.crt", "tests/tls/p256.key", &why);
        c.conn = try gpa.create(Conn);
        c.rl = .{ .cfg = .init(&c.id, false), .conn = c.conn, .start_seq = start_seq, .read_seq = read_seq };
        c.conn.* = .{ .cfg = &c.rl.cfg };
        c.listener = try (try std.net.Address.parseIp("127.0.0.1", 0)).listen(.{});
        c.thread = try std.Thread.spawn(.{}, ReadLoop.serve, .{ &c.rl, c.listener.stream.handle });
        c.raw = try Raw.open(gpa, c.listener.listen_address.getPort());
        return c;
    }

    fn stop(c: *RawCase) void {
        c.raw.close(c.gpa);
        c.thread.join();
        c.listener.deinit();
        c.gpa.destroy(c.conn);
        c.id.deinit();
        c.gpa.destroy(c);
    }
};

test "server: an empty handshake record after the handshake is unexpected_message" {
    const c = try RawCase.start(std.testing.allocator, null);
    defer c.stop();
    try c.raw.send(.handshake, "");
    try std.testing.expectEqual(@as(?u8, @intFromEnum(Alert.unexpected_message)), try c.raw.alert());
}

test "server: an encrypted ChangeCipherSpec is unexpected_message" {
    const c = try RawCase.start(std.testing.allocator, null);
    defer c.stop();
    try c.raw.send(.change_cipher_spec, &.{1});
    try std.testing.expectEqual(@as(?u8, @intFromEnum(Alert.unexpected_message)), try c.raw.alert());
}

test "server: a flood of KeyUpdates is cut off" {
    const c = try RawCase.start(std.testing.allocator, null);
    defer c.stop();
    for (0..max_key_updates + 2) |_| {
        c.raw.send(.handshake, &.{ 24, 0, 0, 1, 0 }) catch break;
        c.raw.nextClientKey();
    }
    try std.testing.expectEqual(@as(?u8, @intFromEnum(Alert.unexpected_message)), try c.raw.alert());
}

test "server: a flood of user_canceled alerts is cut off" {
    const c = try RawCase.start(std.testing.allocator, null);
    defer c.stop();
    for (0..max_empty + 2) |_| c.raw.send(.alert, &.{ 1, @intFromEnum(Alert.user_canceled) }) catch break;
    try std.testing.expectEqual(@as(?u8, @intFromEnum(Alert.unexpected_message)), try c.raw.alert());
}

test "server: application data inside a fragmented handshake message is unexpected_message" {
    const c = try RawCase.start(std.testing.allocator, null);
    defer c.stop();
    try c.raw.send(.handshake, &.{ 24, 0, 0 });
    try c.raw.send(.application_data, "GET / HTTP/1.1\r\n");
    try std.testing.expectEqual(@as(?u8, @intFromEnum(Alert.unexpected_message)), try c.raw.alert());
}

test "server: it updates its key before a key reaches its record limit" {
    const c = try RawCase.start(std.testing.allocator, rekey_after - 1);
    defer c.stop();
    c.raw.s.seq = rekey_after - 1;
    var buf: [record_max]u8 = undefined;
    const first = (try c.raw.recv(&buf)) orelse return error.NoRecord;
    try std.testing.expectEqualStrings("a", first.plain);
    const update = (try c.raw.recv(&buf)) orelse return error.NoRecord;
    try std.testing.expectEqual(schedule.ContentType.handshake, update.inner);
    try std.testing.expectEqualSlices(u8, &.{ 24, 0, 0, 1, 0 }, update.plain);
    c.raw.nextServerKey();
    const second = (try c.raw.recv(&buf)) orelse return error.NoRecord;
    try std.testing.expectEqualStrings("b", second.plain);
    const third = (try c.raw.recv(&buf)) orelse return error.NoRecord;
    try std.testing.expectEqualStrings("c", third.plain);
}

test "server: KeyUpdates are capped per connection, data between them or not" {
    const c = try RawCase.start(std.testing.allocator, null);
    defer c.stop();
    for (0..max_key_updates + 2) |_| {
        c.raw.send(.handshake, &.{ 24, 0, 0, 1, 0 }) catch break;
        c.raw.nextClientKey();
        c.raw.send(.application_data, "x") catch break;
    }
    try std.testing.expectEqual(@as(?u8, @intFromEnum(Alert.unexpected_message)), try c.raw.alert());
}

test "server: past its read limit it asks the client to update its key, and closes if it never does" {
    {
        const c = try RawCase.startWith(std.testing.allocator, null, rekey_after - 1);
        defer c.stop();
        c.raw.c.seq = rekey_after - 1;
        try c.raw.send(.application_data, "x");
        var buf: [record_max]u8 = undefined;
        const rec = (try c.raw.recv(&buf)) orelse return error.NoRecord;
        try std.testing.expectEqual(schedule.ContentType.handshake, rec.inner);
        try std.testing.expectEqualSlices(u8, &.{ 24, 0, 0, 1, 1 }, rec.plain);
    }
    {
        const c = try RawCase.startWith(std.testing.allocator, null, read_limit - 1);
        defer c.stop();
        c.raw.c.seq = read_limit - 1;
        try c.raw.send(.application_data, "x");
        var buf: [record_max]u8 = undefined;
        while (try c.raw.recv(&buf)) |rec| {
            if (rec.inner == .handshake) {
                c.raw.nextServerKey();
                continue;
            }
            try std.testing.expectEqual(schedule.ContentType.alert, rec.inner);
            try std.testing.expectEqual(@as(u8, @intFromEnum(Alert.unexpected_message)), rec.plain[1]);
            return;
        }
        return error.NoAlert;
    }
}

test "server: a fatal alert inside a fragmented message is taken, not answered" {
    const c = try RawCase.start(std.testing.allocator, null);
    defer c.stop();
    try c.raw.send(.handshake, &.{ 24, 0, 0 });
    try c.raw.send(.alert, &.{ 2, @intFromEnum(Alert.internal_error) });
    try std.testing.expectEqual(@as(?u8, null), try c.raw.alert());
}

test "server: a post-handshake message other than KeyUpdate is refused at its header" {
    const c = try RawCase.start(std.testing.allocator, null);
    defer c.stop();
    try c.raw.send(.handshake, &.{ 4, 0, 0x75, 0x30 });
    try std.testing.expectEqual(@as(?u8, @intFromEnum(Alert.unexpected_message)), try c.raw.alert());
}

test "server: a wiped connection is closed, switches on no session, names no peer" {
    var why = identity.Refusal{};
    var id = try identity.load(std.testing.allocator, "tests/tls/p256.crt", "tests/tls/p256.key", &why);
    defer id.deinit();
    var cfg = Config.init(&id, false);
    const conn = try std.testing.allocator.create(Conn);
    defer std.testing.allocator.destroy(conn);
    conn.* = .{ .cfg = &cfg };
    conn.reset(-1);
    conn.suite = .aes_256_gcm_sha384;
    conn.session = schedule.Any.init(.aes_256_gcm_sha384);
    @memcpy(conn.peer_name_buf[0..5], "alice");
    conn.peer_name_len = 5;
    conn.wipe();
    try std.testing.expect(conn.suite == null);
    try std.testing.expect(conn.peerName() == null);
    try std.testing.expectError(error.Closed, conn.write(&.{"x"}, clock.ms() + 100));
    var buf: [8]u8 = undefined;
    try std.testing.expectError(error.Closed, conn.read(&buf, clock.ms() + 100));
    conn.close();
}

test "server: a replaced identity is freed only once no handshake holds it" {
    var why = identity.Refusal{};
    var a = try identity.load(std.testing.allocator, "tests/tls/p256.crt", "tests/tls/p256.key", &why);
    defer a.deinit();
    var b = try identity.load(std.testing.allocator, "tests/tls/p384.crt", "tests/tls/p384.key", &why);
    defer b.deinit();
    var cfg = Config.init(&a, false);
    const held = cfg.acquire();
    try std.testing.expect(held == &a);
    const old = cfg.swap(&b);
    try std.testing.expect(old == &a);
    try std.testing.expect(!cfg.idle(old));
    try std.testing.expect(cfg.acquire() == &b);
    cfg.release(&b);
    cfg.release(held);
    try std.testing.expect(cfg.idle(old));
}

test "server: a warning alert inside a fragmented message is unexpected_message" {
    const c = try RawCase.start(std.testing.allocator, null);
    defer c.stop();
    try c.raw.send(.handshake, &.{ 24, 0, 0 });
    try c.raw.send(.alert, &.{ 1, @intFromEnum(Alert.user_canceled) });
    try std.testing.expectEqual(@as(?u8, @intFromEnum(Alert.unexpected_message)), try c.raw.alert());
}

test "server: a KeyUpdate arriving at the read limit renews the key instead of ending the connection" {
    const c = try RawCase.startWith(std.testing.allocator, null, read_limit - 1);
    defer c.stop();
    c.raw.c.seq = read_limit - 1;
    try c.raw.send(.handshake, &.{ 24, 0, 0, 1, 0 });
    c.raw.nextClientKey();
    try c.raw.send(.application_data, "x");
    try posix.shutdown(c.raw.stream.handle, .send);
    try std.testing.expectEqual(@as(?u8, null), try c.raw.alert());
}

const FuzzTls = struct { conn: *Conn };

fn fuzzHandshake(ctx: FuzzTls, input: []const u8) anyerror!void {
    var fds: [2]posix.socket_t = undefined;
    if (std.os.linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0, &fds) != 0) return error.SocketPair;
    defer posix.close(fds[0]);
    defer posix.close(fds[1]);
    const n = @min(input.len, 32 << 10);
    var off: usize = 0;
    while (off < n) off += posix.write(fds[1], input[off..n]) catch break;
    posix.shutdown(fds[1], .send) catch {};
    ctx.conn.reset(fds[0]);
    defer ctx.conn.wipe();
    ctx.conn.handshake(clock.ms() + 500) catch return;
    var buf: [256]u8 = undefined;
    _ = ctx.conn.read(&buf, clock.ms() + 100) catch {};
}

test "fuzz: the TLS server takes any client bytes and ends in a handshake, an alert or a close" {
    const gpa = std.testing.allocator;
    var why = identity.Refusal{};
    var id = try identity.load(gpa, "tests/tls/p256.crt", "tests/tls/p256.key", &why);
    defer id.deinit();
    var cfg = Config.init(&id, false);
    const conn = try gpa.create(Conn);
    defer gpa.destroy(conn);
    conn.* = .{ .cfg = &cfg };
    var b1: [256]u8 = undefined;
    var b2: [2048]u8 = undefined;
    const x25519 = try craftedHello(&b1, 0x001d, 32, true);
    const hybrid = try craftedHello(&b2, 0x11ec, 1216, true);
    try std.testing.fuzz(FuzzTls{ .conn = conn }, fuzzHandshake, .{ .corpus = &.{ x25519, hybrid } });
}

test "server: a ClientHello legacy_version of 0x0300 or less is protocol_version, whatever supported_versions says" {
    var buf: [256]u8 = undefined;
    const ch = try craftedHello(&buf, 0x001d, 32, true);
    var bytes: [256]u8 = undefined;
    @memcpy(bytes[0..ch.len], ch);
    for ([_]u16{ 0x0300, 0x0200, 0x0000 }) |v| {
        std.mem.writeInt(u16, bytes[9..11], v, .big);
        try std.testing.expectEqual(@as(?u8, @intFromEnum(Alert.protocol_version)), try plainAlertFor(bytes[0..ch.len]));
    }
}

test "server: a record whose inner plaintext passes 2^14 + 1 bytes is record_overflow, padding counted" {
    const c = try RawCase.start(std.testing.allocator, null);
    defer c.stop();
    var content: [schedule.max_plain - 8 + 1 + 8]u8 = undefined;
    @memset(content[0 .. schedule.max_plain - 8], 'a');
    content[schedule.max_plain - 8] = @intFromEnum(schedule.ContentType.application_data);
    @memset(content[schedule.max_plain - 7 ..], 0);
    var out: [record_max + 16]u8 = undefined;
    var scratch: [schedule.max_plain + 16]u8 = undefined;
    try c.raw.stream.writeAll(c.raw.c.seal(&out, &scratch, @enumFromInt(0), &content));
    try std.testing.expectEqual(@as(?u8, @intFromEnum(Alert.record_overflow)), try c.raw.alert());
}

test "server: an empty alert record is unexpected_message" {
    const c = try RawCase.start(std.testing.allocator, null);
    defer c.stop();
    try c.raw.send(.alert, &.{});
    try std.testing.expectEqual(@as(?u8, @intFromEnum(Alert.unexpected_message)), try c.raw.alert());
}

test "server: an empty application_data record is unexpected_message, early_data offered or not" {
    try std.testing.expectEqual(@as(?u8, @intFromEnum(Alert.unexpected_message)), try plainAlertFor(&.{ 0x17, 0x03, 0x03, 0x00, 0x00 }));
    var buf: [256]u8 = undefined;
    const ch = try craftedHello(&buf, 0x001d, 32, true);
    var two: [300]u8 = undefined;
    @memcpy(two[0..5], &[_]u8{ 0x17, 0x03, 0x03, 0x00, 0x00 });
    @memcpy(two[5..][0..ch.len], ch);
    try std.testing.expectEqual(@as(?u8, @intFromEnum(Alert.unexpected_message)), try plainAlertFor(two[0 .. 5 + ch.len]));
}

/// One request read in two halves of one record: the first half reaches `a`,
/// whose read with a deadline already past finds no whole record; its state,
/// the half record carried, moves to `b`, which reads the request whole.
const HalfRecord = struct {
    cfg: Config,
    a: *Conn,
    b: *Conn,
    err: ?anyerror = null,
    carried: usize = 0,
    got: [64]u8 = undefined,
    got_len: usize = 0,
    half_in: std.Thread.ResetEvent = .{},
    rest_sent: std.Thread.ResetEvent = .{},

    fn serve(self: *HalfRecord, listen_fd: posix.socket_t) void {
        self.run(listen_fd) catch |e| {
            self.err = e;
        };
    }

    fn run(self: *HalfRecord, listen_fd: posix.socket_t) !void {
        const fd = try posix.accept(listen_fd, null, null, posix.SOCK.CLOEXEC);
        defer posix.close(fd);
        self.a.reset(fd);
        try self.a.handshake(clock.ms() + 5000);
        self.half_in.timedWait(5 * std.time.ns_per_s) catch return error.TestNoHalf;
        std.Thread.sleep(50 * std.time.ns_per_ms);
        var buf: [64]u8 = undefined;
        try std.testing.expectError(error.Timeout, self.a.read(&buf, clock.ms()));
        self.carried = self.a.carryLen();
        var saved = Saved{};
        try self.a.save(&saved, std.testing.allocator);
        self.rest_sent.timedWait(5 * std.time.ns_per_s) catch return error.TestNoRest;
        self.b.restore(&saved, fd, std.testing.allocator);
        self.got_len = try self.b.read(&self.got, clock.ms() + 5000);
        try self.b.write(&.{"ok"}, clock.ms() + 5000);
        self.b.close();
    }
};

test "server: a record half in is carried with the saved state and read whole after" {
    const gpa = std.testing.allocator;
    var why = identity.Refusal{};
    var id = try identity.load(gpa, "tests/tls/p256.crt", "tests/tls/p256.key", &why);
    defer id.deinit();
    const a = try gpa.create(Conn);
    defer gpa.destroy(a);
    const b = try gpa.create(Conn);
    defer gpa.destroy(b);
    var hr = HalfRecord{ .cfg = .init(&id, false), .a = a, .b = b };
    a.* = .{ .cfg = &hr.cfg };
    b.* = .{ .cfg = &hr.cfg };
    const addr = try std.net.Address.parseIp("127.0.0.1", 0);
    var listener = try addr.listen(.{});
    defer listener.deinit();
    const t = try std.Thread.spawn(.{}, HalfRecord.serve, .{ &hr, listener.stream.handle });
    var joined = false;
    defer if (!joined) t.join();
    const stream = try std.net.tcpConnectToAddress(listener.listen_address);
    defer stream.close();
    var rbuf: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
    var wbuf: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
    var sr = stream.reader(&rbuf);
    var sw = stream.writer(&wbuf);
    var crb: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
    var cwb: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
    var client = try std.crypto.tls.Client.init(sr.interface(), &sw.interface, .{ .host = .no_verification, .ca = .no_verification, .read_buffer = &crb, .write_buffer = &cwb });
    try client.writer.writeAll("one whole request");
    try client.writer.flush();
    const record = sw.interface.buffered();
    const cut = record.len / 2;
    try stream.writeAll(record[0..cut]);
    hr.half_in.set();
    std.Thread.sleep(150 * std.time.ns_per_ms);
    try stream.writeAll(record[cut..]);
    sw.interface.end = 0;
    hr.rest_sent.set();
    var got: [8]u8 = undefined;
    try std.testing.expectEqualStrings("ok", got[0..try client.reader.readSliceShort(got[0..2])]);
    t.join();
    joined = true;
    if (hr.err) |e| return e;
    try std.testing.expectEqual(@as(usize, cut), hr.carried);
    try std.testing.expectEqualStrings("one whole request", hr.got[0..hr.got_len]);
    a.wipe();
    b.wipe();
}
