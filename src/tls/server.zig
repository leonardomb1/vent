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
//!   - signature: the identity's one scheme, which the client must list.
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
const posix = std.posix;
const schedule = @import("schedule.zig");
const kex = @import("kex.zig");
const hello = @import("hello.zig");
const identity = @import("identity.zig");
const wire = @import("wire.zig");

pub const Config = struct {
    /// The identity a handshake starting now uses; `vent serve` swaps it on
    /// SIGHUP. One replaced stays alive while vent runs, so a handshake that began
    /// with it ends with it.
    identity: std.atomic.Value(*const identity.Identity),
    pq_only: bool = false,

    pub fn init(id: *const identity.Identity, pq_only: bool) Config {
        return .{ .identity = .init(id), .pq_only = pq_only };
    }
};

pub const Alert = enum(u8) {
    close_notify = 0,
    unexpected_message = 10,
    bad_record_mac = 20,
    record_overflow = 22,
    handshake_failure = 40,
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
        error.Internal => .internal_error,
    };
}

const record_max = schedule.header_len + schedule.max_cipher;
const hs_max = 32 << 10;
const flight_max = 32 << 10;
const poll_slice_ms = 200;
const max_empty = 32;
const alpn_http11 = "http/1.1";

pub const Conn = struct {
    fd: posix.socket_t = -1,
    cfg: *const Config,
    stop: ?*const std.atomic.Value(bool) = null,

    session: schedule.Any = undefined,
    in_handshake: bool = true,
    group: ?kex.Group = null,
    suite: ?schedule.Suite = null,
    retried: bool = false,
    sent_alert: ?Alert = null,
    peer_alert: ?u8 = null,
    eof: bool = false,
    closed: bool = false,
    empty: u32 = 0,

    in: [2 * record_max]u8 = undefined,
    in_start: usize = 0,
    in_end: usize = 0,
    plain: [schedule.max_cipher]u8 = undefined,
    plain_pos: usize = 0,
    plain_len: usize = 0,
    hs: [hs_max]u8 = undefined,
    hs_len: usize = 0,
    flight: [flight_max]u8 = undefined,
    out: [schedule.header_len + schedule.max_plain + 1 + 16]u8 = undefined,
    scratch: [schedule.max_plain + 1]u8 = undefined,

    /// Readies the connection for a new socket, keeping its buffers.
    pub fn reset(self: *Conn, fd: posix.socket_t) void {
        self.fd = fd;
        self.in_handshake = true;
        self.group = null;
        self.suite = null;
        self.retried = false;
        self.sent_alert = null;
        self.peer_alert = null;
        self.eof = false;
        self.closed = false;
        self.empty = 0;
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
    /// close_notify.
    pub fn read(self: *Conn, out: []u8, deadline_ms: i64) Error!usize {
        return self.readApp(out, deadline_ms) catch |e| return self.fatal(e);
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
        self.sendAlert(.close_notify, 1, std.time.milliTimestamp() + 1000) catch {};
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
        self.sendAlert(a, 2, std.time.milliTimestamp() + 1000) catch {};
        self.closed = true;
        return error.AlertSent;
    }

    fn run(self: *Conn, deadline: i64) !void {
        const m1 = try self.nextHandshake(deadline);
        if (m1[0] != 1) return error.Unexpected;
        var h = try hello.parse(m1[4..]);
        if (!h.tls13) return error.ProtocolVersion;
        const suite = for (schedule.preference) |s| {
            if (h.offersSuite(@intFromEnum(s))) break s;
        } else return error.HandshakeFailure;
        if (h.sig_algs.len == 0 or h.groups.len == 0) return error.MissingExtension;
        const ident = self.cfg.identity.load(.acquire);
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
        self.hsConsume(m1.len);

        var share_buf: [kex.max_share]u8 = undefined;
        var share: []const u8 = undefined;
        if (h.share(@intFromEnum(group))) |s| {
            @memcpy(share_buf[0..s.len], s);
            share = share_buf[0..s.len];
        } else {
            if (self.hs_len != 0) return error.Unexpected;
            self.session.foldHello();
            var hrr_buf: [128]u8 = undefined;
            const hrr = try helloRetry(&hrr_buf, sid, suite, group);
            self.session.add(hrr);
            try self.sendPlain(.handshake, hrr, deadline);
            if (sid.len > 0) try self.sendPlain(.change_cipher_spec, &.{1}, deadline);
            self.retried = true;
            const m2 = try self.nextHandshake(deadline);
            if (m2[0] != 1) return error.Unexpected;
            h = try hello.parse(m2[4..]);
            if (!h.tls13 or !h.offersSuite(@intFromEnum(suite)) or h.n_shares != 1 or h.early_data or !std.mem.eql(u8, h.session_id, sid)) return error.IllegalParameter;
            const s = h.share(@intFromEnum(group)) orelse return error.IllegalParameter;
            if (!h.alpnOffers(alpn_http11)) return error.NoAlpn;
            @memcpy(share_buf[0..s.len], s);
            share = share_buf[0..s.len];
            self.session.add(m2);
            self.hsConsume(m2.len);
        }
        if (self.hs_len != 0) return error.Unexpected;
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

        var expect_buf: [48]u8 = undefined;
        var expect: []const u8 = undefined;
        switch (self.session) {
            inline else => |*s| {
                s.application();
                s.write = @TypeOf(s.*).keys(s.s_ap);
                const e = s.finished(s.c_hs);
                @memcpy(expect_buf[0..e.len], &e);
                expect = expect_buf[0..e.len];
            },
        }
        const cf = try self.nextHandshake(deadline);
        if (cf[0] != 20) return error.Unexpected;
        if (cf.len != 4 + expect.len or !std.crypto.timing_safe.eql([48]u8, pad48(cf[4..]), pad48(expect))) return error.DecryptError;
        self.hsConsume(cf.len);
        if (self.hs_len != 0) return error.Unexpected;
        switch (self.session) {
            inline else => |*s| s.read = @TypeOf(s.*).keys(s.c_ap),
        }
    }

    fn readApp(self: *Conn, out: []u8, deadline: i64) !usize {
        while (true) {
            if (self.plain_pos < self.plain_len) {
                const n = @min(out.len, self.plain_len - self.plain_pos);
                @memcpy(out[0..n], self.plain[self.plain_pos..][0..n]);
                self.plain_pos += n;
                return n;
            }
            if (self.eof) return 0;
            const rec = try self.nextRecord(deadline);
            switch (rec.inner) {
                .application_data => {
                    if (rec.plain.len == 0) {
                        try self.countEmpty();
                        continue;
                    }
                    self.empty = 0;
                    self.plain_pos = @intFromPtr(rec.plain.ptr) - @intFromPtr(&self.plain);
                    self.plain_len = self.plain_pos + rec.plain.len;
                },
                .handshake => {
                    try self.hsAppend(rec.plain);
                    while (self.hs_len >= 4) {
                        const len = std.mem.readInt(u24, self.hs[1..4], .big);
                        if (self.hs_len < 4 + len) break;
                        const msg = self.hs[0 .. 4 + len];
                        if (msg[0] != 24) return error.Unexpected;
                        if (len != 1) return error.Decode;
                        if (msg[4] > 1) return error.IllegalParameter;
                        const request = msg[4] == 1;
                        self.hsConsume(4 + len);
                        if (self.hs_len != 0) return error.Unexpected;
                        try self.keyUpdate(request, deadline);
                    }
                },
                .alert => try self.onAlert(rec.plain),
                else => return error.Unexpected,
            }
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
        if (body.len != 2) return error.Decode;
        switch (body[1]) {
            @intFromEnum(Alert.close_notify) => {
                self.eof = true;
            },
            @intFromEnum(Alert.user_canceled) => {},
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
                const len = std.mem.readInt(u24, self.hs[1..4], .big);
                if (4 + len > hs_max) return error.IllegalParameter;
                if (self.hs_len >= 4 + len) return self.hs[0 .. 4 + len];
            }
            const rec = try self.nextRecord(deadline);
            switch (rec.inner) {
                .handshake => {
                    if (rec.plain.len == 0) return error.Unexpected;
                    try self.hsAppend(rec.plain);
                },
                .alert => {
                    try self.onAlert(rec.plain);
                    if (self.eof) return error.Closed;
                },
                .change_cipher_spec => {
                    try self.countEmpty();
                },
                else => return error.Unexpected,
            }
        }
    }

    fn hsAppend(self: *Conn, bytes: []const u8) !void {
        if (hs_max - self.hs_len < bytes.len) return error.IllegalParameter;
        @memcpy(self.hs[self.hs_len..][0..bytes.len], bytes);
        self.hs_len += bytes.len;
    }

    fn hsConsume(self: *Conn, n: usize) void {
        std.mem.copyForwards(u8, self.hs[0 .. self.hs_len - n], self.hs[n..self.hs_len]);
        self.hs_len -= n;
    }

    const Record = struct { inner: schedule.ContentType, plain: []u8 };

    /// The next record, opened when read keys are in place. A plaintext record is
    /// returned in place, in `in`; it holds until the next call.
    fn nextRecord(self: *Conn, deadline: i64) !Record {
        while (self.in_end - self.in_start < schedule.header_len) try self.fill(deadline);
        const hdr = self.in[self.in_start..][0..schedule.header_len];
        const ctype: schedule.ContentType = @enumFromInt(hdr[0]);
        const len = std.mem.readInt(u16, hdr[3..5], .big);
        const encrypted = self.readKeys();
        switch (ctype) {
            .application_data => {
                if (!encrypted) return error.Unexpected;
                if (len > schedule.max_cipher) return error.RecordOverflow;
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
                const o = (&s.read.?).open(&header, body, &self.plain) catch |e| return switch (e) {
                    error.BadRecordMac => error.BadRecordMac,
                    error.UnexpectedMessage => error.Unexpected,
                };
                break :blk Record{ .inner = o.inner, .plain = o.plain };
            },
        };
        if (opened.plain.len > schedule.max_plain) return error.RecordOverflow;
        return opened;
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
            const left = deadline - std.time.milliTimestamp();
            if (left <= 0) return error.Timeout;
            var fds = [_]posix.pollfd{.{ .fd = self.fd, .events = posix.POLL.IN, .revents = 0 }};
            const ready = posix.poll(&fds, @intCast(@min(left, poll_slice_ms))) catch return error.Closed;
            if (ready == 0) continue;
            const n = posix.recv(self.fd, self.in[self.in_end..], 0) catch return error.Closed;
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
        const rec = switch (self.session) {
            inline else => |*s| (&s.write.?).seal(&self.out, &self.scratch, inner, plain),
        };
        try self.sendAll(rec, false, deadline);
    }

    fn sendAlert(self: *Conn, a: Alert, level: u8, deadline: i64) !void {
        const body = [_]u8{ level, @intFromEnum(a) };
        if (self.writeKeys()) return self.sendRecord(.alert, &body, deadline);
        return self.sendPlain(.alert, &body, deadline);
    }

    fn sendAll(self: *Conn, bytes: []const u8, more: bool, deadline: i64) !void {
        var off: usize = 0;
        const flags: u32 = posix.MSG.NOSIGNAL | posix.MSG.DONTWAIT | (if (more) @as(u32, posix.MSG.MORE) else 0);
        while (off < bytes.len) {
            const n = posix.send(self.fd, bytes[off..], flags) catch |e| switch (e) {
                error.WouldBlock => {
                    const left = deadline - std.time.milliTimestamp();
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
        const deadline = std.time.milliTimestamp() + 10_000;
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
}

test "server: Zig std's TLS client completes a hybrid post-quantum handshake (ECDSA keys: std 0.15.2's client cannot verify Ed25519)" {
    try stdClientRoundTrip("tests/tls/p256.crt", "tests/tls/p256.key", false);
    try stdClientRoundTrip("tests/tls/p384.crt", "tests/tls/p384.key", true);
    try stdClientRoundTrip("tests/tls/chain.crt", "tests/tls/leaf.key", false);
}
