//! The TLS 1.3 cipher suites vent speaks, their key schedule (RFC 8446 §7.1) and
//! record protection (§5.2). No PSK is ever used, so the early secret is always
//! the extract of zeros. A suite is chosen once per connection; `Session` is then
//! one comptime-specialized schedule and pair of record keys, reached through a
//! union so no record pays more than one switch.
//!
//! Server preference: AES-256-GCM/SHA-384, ChaCha20-Poly1305/SHA-256,
//! AES-128-GCM/SHA-256. The 256-bit key comes first, as CNSA 2.0 asks for
//! quantum-era symmetric strength.

const std = @import("std");
const tls = std.crypto.tls;

pub const Suite = enum(u16) {
    aes_128_gcm_sha256 = 0x1301,
    aes_256_gcm_sha384 = 0x1302,
    chacha20_poly1305_sha256 = 0x1303,

    pub fn name(self: Suite) []const u8 {
        return switch (self) {
            .aes_128_gcm_sha256 => "TLS_AES_128_GCM_SHA256",
            .aes_256_gcm_sha384 => "TLS_AES_256_GCM_SHA384",
            .chacha20_poly1305_sha256 => "TLS_CHACHA20_POLY1305_SHA256",
        };
    }
};

pub const preference = [_]Suite{ .aes_256_gcm_sha384, .chacha20_poly1305_sha256, .aes_128_gcm_sha256 };

pub const ContentType = enum(u8) { change_cipher_spec = 20, alert = 21, handshake = 22, application_data = 23, _ };

/// The longest plaintext a record carries, and the most its ciphertext adds.
pub const max_plain = 1 << 14;
pub const max_cipher = max_plain + 256;
pub const header_len = 5;

/// One direction's record keys: the AEAD key, the IV, and the record sequence.
pub fn Traffic(comptime Aead: type) type {
    return struct {
        const Self = @This();
        key: [Aead.key_length]u8,
        iv: [Aead.nonce_length]u8,
        seq: u64 = 0,

        fn nonce(self: *const Self) [Aead.nonce_length]u8 {
            var n = self.iv;
            var s: [8]u8 = undefined;
            std.mem.writeInt(u64, &s, self.seq, .big);
            for (s, 0..) |b, i| n[Aead.nonce_length - 8 + i] ^= b;
            return n;
        }

        /// The record carrying `plain` as `inner`, written to `out`, which must hold
        /// `plain.len + header_len + 1 + Aead.tag_length` bytes; `scratch` holds
        /// `plain.len + 1`.
        pub fn seal(self: *Self, out: []u8, scratch: []u8, inner: ContentType, plain: []const u8) []u8 {
            const body_len = plain.len + 1;
            const total = body_len + Aead.tag_length;
            out[0] = @intFromEnum(ContentType.application_data);
            out[1] = 0x03;
            out[2] = 0x03;
            std.mem.writeInt(u16, out[3..5], @intCast(total), .big);
            @memcpy(scratch[0..plain.len], plain);
            scratch[plain.len] = @intFromEnum(inner);
            Aead.encrypt(out[header_len..][0..body_len], out[header_len + body_len ..][0..Aead.tag_length], scratch[0..body_len], out[0..header_len], self.nonce(), self.key);
            self.seq += 1;
            return out[0 .. header_len + total];
        }

        pub const Opened = struct { inner: ContentType, plain: []u8 };

        /// Decrypts the record `header` heads, its `body` (ciphertext and tag), into
        /// `out`; strips the zero padding and reads the inner content type.
        pub fn open(self: *Self, header: *const [header_len]u8, body: []const u8, out: []u8) error{ BadRecordMac, UnexpectedMessage }!Opened {
            if (body.len < Aead.tag_length + 1) return error.BadRecordMac;
            const ct_len = body.len - Aead.tag_length;
            Aead.decrypt(out[0..ct_len], body[0..ct_len], body[ct_len..][0..Aead.tag_length].*, header, self.nonce(), self.key) catch return error.BadRecordMac;
            self.seq += 1;
            var n = ct_len;
            while (n > 0 and out[n - 1] == 0) n -= 1;
            if (n == 0) return error.UnexpectedMessage;
            return .{ .inner = @enumFromInt(out[n - 1]), .plain = out[0 .. n - 1] };
        }
    };
}

/// The schedule of one suite: its transcript hash, secrets, and record keys.
pub fn Session(comptime Aead: type, comptime Hash: type) type {
    return struct {
        const Self = @This();
        pub const Hmac = std.crypto.auth.hmac.Hmac(Hash);
        pub const Hkdf = std.crypto.kdf.hkdf.Hkdf(Hmac);
        pub const hash_len = Hash.digest_length;
        pub const T = Traffic(Aead);
        pub const tag_len = Aead.tag_length;

        transcript: Hash,
        handshake_secret: [hash_len]u8 = undefined,
        master_secret: [hash_len]u8 = undefined,
        c_hs: [hash_len]u8 = undefined,
        s_hs: [hash_len]u8 = undefined,
        c_ap: [hash_len]u8 = undefined,
        s_ap: [hash_len]u8 = undefined,
        read: ?T = null,
        write: ?T = null,

        pub fn init() Self {
            return .{ .transcript = Hash.init(.{}) };
        }

        pub fn add(self: *Self, msg: []const u8) void {
            self.transcript.update(msg);
        }

        pub fn hash(self: *const Self) [hash_len]u8 {
            var t = self.transcript;
            return t.finalResult();
        }

        fn label(secret: [hash_len]u8, l: []const u8, ctx: []const u8) [hash_len]u8 {
            return tls.hkdfExpandLabel(Hkdf, secret, l, ctx, hash_len);
        }

        /// The handshake secrets from the key exchange's shared secret, over the
        /// transcript up to the ServerHello.
        pub fn handshake(self: *Self, shared: []const u8) void {
            const zeros = [_]u8{0} ** hash_len;
            const early = Hkdf.extract(&zeros, &zeros);
            const empty = tls.emptyHash(Hash);
            self.handshake_secret = Hkdf.extract(&label(early, "derived", &empty), shared);
            const h = self.hash();
            self.c_hs = label(self.handshake_secret, "c hs traffic", &h);
            self.s_hs = label(self.handshake_secret, "s hs traffic", &h);
            self.master_secret = Hkdf.extract(&label(self.handshake_secret, "derived", &empty), &zeros);
            self.read = keys(self.c_hs);
            self.write = keys(self.s_hs);
        }

        /// The application secrets, over the transcript up to the server Finished.
        pub fn application(self: *Self) void {
            const h = self.hash();
            self.c_ap = label(self.master_secret, "c ap traffic", &h);
            self.s_ap = label(self.master_secret, "s ap traffic", &h);
        }

        pub fn keys(secret: [hash_len]u8) T {
            return .{
                .key = tls.hkdfExpandLabel(Hkdf, secret, "key", "", Aead.key_length),
                .iv = tls.hkdfExpandLabel(Hkdf, secret, "iv", "", Aead.nonce_length),
            };
        }

        /// The Finished verify_data `secret`'s side sends over the transcript so far.
        pub fn finished(self: *const Self, secret: [hash_len]u8) [hash_len]u8 {
            const key = label(secret, "finished", "");
            var out: [hash_len]u8 = undefined;
            const h = self.hash();
            Hmac.create(&out, &h, &key);
            return out;
        }

        /// The next application secret after a KeyUpdate.
        pub fn next(secret: [hash_len]u8) [hash_len]u8 {
            return label(secret, "traffic upd", "");
        }
    };
}

const Aes128 = std.crypto.aead.aes_gcm.Aes128Gcm;
const Aes256 = std.crypto.aead.aes_gcm.Aes256Gcm;
const ChaCha = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Sha384 = std.crypto.hash.sha2.Sha384;

pub const Any = union(Suite) {
    aes_128_gcm_sha256: Session(Aes128, Sha256),
    aes_256_gcm_sha384: Session(Aes256, Sha384),
    chacha20_poly1305_sha256: Session(ChaCha, Sha256),

    pub fn init(s: Suite) Any {
        return switch (s) {
            inline else => |tag| @unionInit(Any, @tagName(tag), .init()),
        };
    }

    pub fn hashLen(self: *const Any) usize {
        return switch (self.*) {
            inline else => |*s| @TypeOf(s.*).hash_len,
        };
    }

    pub fn add(self: *Any, msg: []const u8) void {
        switch (self.*) {
            inline else => |*s| s.add(msg),
        }
    }

    /// The transcript hash so far, into `out`; its length.
    pub fn hash(self: *const Any, out: *[48]u8) []const u8 {
        return switch (self.*) {
            inline else => |*s| blk: {
                const h = s.hash();
                @memcpy(out[0..h.len], &h);
                break :blk out[0..h.len];
            },
        };
    }

    /// Replaces the transcript with `message_hash` of what it held: after a
    /// HelloRetryRequest the first ClientHello counts only by its hash (§4.4.1).
    pub fn foldHello(self: *Any) void {
        switch (self.*) {
            inline else => |*s| {
                const h = s.hash();
                s.transcript = @TypeOf(s.transcript).init(.{});
                s.add(&.{ 254, 0, 0, @intCast(h.len) });
                s.add(&h);
            },
        }
    }
};

fn unhex(comptime s: []const u8) [s.len / 2]u8 {
    var out: [s.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

const v = @import("testdata/rfc8448.zig");

test "schedule: RFC 8448's handshake and application secrets, keys and Finished" {
    @setEvalBranchQuota(100_000);
    const S = Session(Aes128, Sha256);
    const shared = try std.crypto.dh.X25519.scalarmult(unhex(v.server_priv), unhex(v.client_pub));
    try std.testing.expectEqualSlices(u8, &unhex(v.shared), &shared);
    var s = S.init();
    s.add(&unhex(v.client_hello));
    s.add(&unhex(v.server_hello));
    s.handshake(&shared);
    try std.testing.expectEqualSlices(u8, &unhex(v.handshake_secret), &s.handshake_secret);
    try std.testing.expectEqualSlices(u8, &unhex(v.c_hs), &s.c_hs);
    try std.testing.expectEqualSlices(u8, &unhex(v.s_hs), &s.s_hs);
    try std.testing.expectEqualSlices(u8, &unhex(v.master), &s.master_secret);
    try std.testing.expectEqualSlices(u8, &unhex(v.s_hs_key), &s.write.?.key);
    try std.testing.expectEqualSlices(u8, &unhex(v.s_hs_iv), &s.write.?.iv);

    const flight = unhex(v.s_flight_payload);
    s.add(flight[0 .. flight.len - 36]);
    try std.testing.expectEqualSlices(u8, &unhex(v.s_finished), &s.finished(s.s_hs));
    s.add(flight[flight.len - 36 ..]);
    s.application();
    try std.testing.expectEqualSlices(u8, &unhex(v.c_ap), &s.c_ap);
    try std.testing.expectEqualSlices(u8, &unhex(v.s_ap), &s.s_ap);
    const ap = S.keys(s.s_ap);
    try std.testing.expectEqualSlices(u8, &unhex(v.s_ap_key), &ap.key);
    try std.testing.expectEqualSlices(u8, &unhex(v.s_ap_iv), &ap.iv);
}

test "schedule: RFC 8448's encrypted server flight, sealed and opened" {
    @setEvalBranchQuota(200_000);
    const T = Traffic(Aes128);
    const flight = unhex(v.s_flight_payload);
    const want = unhex(v.s_flight_record);
    var t = T{ .key = unhex(v.s_hs_key), .iv = unhex(v.s_hs_iv) };
    var out: [want.len]u8 = undefined;
    var scratch: [flight.len + 1]u8 = undefined;
    const rec = t.seal(&out, &scratch, .handshake, &flight);
    try std.testing.expectEqualSlices(u8, &want, rec);

    var r = T{ .key = unhex(v.s_hs_key), .iv = unhex(v.s_hs_iv) };
    var plain: [want.len]u8 = undefined;
    const got = try r.open(want[0..5], want[5..], &plain);
    try std.testing.expectEqual(ContentType.handshake, got.inner);
    try std.testing.expectEqualSlices(u8, &flight, got.plain);

    var bad = want;
    bad[100] ^= 1;
    var r2 = T{ .key = unhex(v.s_hs_key), .iv = unhex(v.s_hs_iv) };
    try std.testing.expectError(error.BadRecordMac, r2.open(bad[0..5], bad[5..], &plain));
}

test "schedule: every suite seals what it opens, padding stripped" {
    inline for (.{ Aes128, Aes256, ChaCha }) |A| {
        const T = Traffic(A);
        var w = T{ .key = [_]u8{7} ** A.key_length, .iv = [_]u8{9} ** A.nonce_length };
        var r = w;
        var out: [64]u8 = undefined;
        var scratch: [16]u8 = undefined;
        const rec = w.seal(&out, &scratch, .application_data, "hello");
        var plain: [64]u8 = undefined;
        const got = try r.open(rec[0..5], rec[5..], &plain);
        try std.testing.expectEqualStrings("hello", got.plain);
        try std.testing.expectEqual(@as(u64, 1), r.seq);
    }
}
