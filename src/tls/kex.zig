//! The key exchange groups vent answers, the server's side of each: three hybrid
//! post-quantum groups (draft-ietf-tls-ecdhe-mlkem) and three classical ones.
//!
//!   X25519MLKEM768      client: ML-KEM-768 key ‖ X25519 share   server: ciphertext ‖ share
//!   SecP256r1MLKEM768   client: P-256 point ‖ ML-KEM-768 key    server: point ‖ ciphertext
//!   SecP384r1MLKEM1024  client: P-384 point ‖ ML-KEM-1024 key   server: point ‖ ciphertext
//!
//! X25519MLKEM768 puts ML-KEM first in its shares and in its shared secret; the
//! other two put the curve first. A hybrid holds as long as either half does: an
//! attacker must break both ML-KEM and the curve, so a recording made today stays
//! sealed against a quantum computer. Preference is the hybrids first, X25519's
//! first of them, as browsers and OpenSSL 3.5 offer it; then the classical groups,
//! which `pq_only` leaves out.
//!
//! Every peer value is checked: an ML-KEM key must be canonical (FIPS 203 §7.2), a
//! point must be on its curve and uncompressed (RFC 8446 §4.2.8.2), and an X25519
//! or ECDH result must not be the identity. ECDH multiplies in constant time.

const std = @import("std");
const crypto = std.crypto;

const MlKem768 = crypto.kem.ml_kem.MLKem768;
const MlKem1024 = crypto.kem.ml_kem.MLKem1024;
const X25519 = crypto.dh.X25519;
const P256 = crypto.ecc.P256;
const P384 = crypto.ecc.P384;

pub const Group = enum(u16) {
    secp256r1 = 0x0017,
    secp384r1 = 0x0018,
    x25519 = 0x001D,
    secp256r1_mlkem768 = 0x11EB,
    x25519_mlkem768 = 0x11EC,
    secp384r1_mlkem1024 = 0x11ED,

    pub fn name(self: Group) []const u8 {
        return switch (self) {
            .secp256r1 => "secp256r1",
            .secp384r1 => "secp384r1",
            .x25519 => "x25519",
            .secp256r1_mlkem768 => "SecP256r1MLKEM768",
            .x25519_mlkem768 => "X25519MLKEM768",
            .secp384r1_mlkem1024 => "SecP384r1MLKEM1024",
        };
    }

    pub fn hybrid(self: Group) bool {
        return switch (self) {
            .secp256r1_mlkem768, .x25519_mlkem768, .secp384r1_mlkem1024 => true,
            else => false,
        };
    }
};

pub const preference = [_]Group{ .x25519_mlkem768, .secp256r1_mlkem768, .secp384r1_mlkem1024, .x25519, .secp256r1, .secp384r1 };

const p256_point = 65;
const p384_point = 97;
/// The longest share a client sends, and the longest the server answers.
pub const max_client_share = p384_point + MlKem1024.PublicKey.bytes_length;
pub const max_share = p384_point + MlKem1024.ciphertext_length;
pub const max_secret = 48 + 32;

pub const Answer = struct {
    share_buf: [max_share]u8 = undefined,
    share_len: usize = 0,
    secret_buf: [max_secret]u8 = undefined,
    secret_len: usize = 0,

    pub fn share(self: *const Answer) []const u8 {
        return self.share_buf[0..self.share_len];
    }

    pub fn secret(self: *const Answer) []const u8 {
        return self.secret_buf[0..self.secret_len];
    }

    fn putShare(self: *Answer, parts: []const []const u8) void {
        for (parts) |p| {
            @memcpy(self.share_buf[self.share_len..][0..p.len], p);
            self.share_len += p.len;
        }
    }

    fn putSecret(self: *Answer, parts: []const []const u8) void {
        for (parts) |p| {
            @memcpy(self.secret_buf[self.secret_len..][0..p.len], p);
            self.secret_len += p.len;
        }
    }

    /// Zeroes the secret once the schedule took it.
    pub fn wipe(self: *Answer) void {
        crypto.secureZero(u8, &self.secret_buf);
    }
};

pub const Error = error{IllegalParameter};

/// The server's share and the shared secret for the client's `share` in `g`.
pub fn answer(g: Group, share: []const u8, out: *Answer) Error!void {
    out.* = .{};
    switch (g) {
        .x25519 => {
            if (share.len != X25519.public_length) return error.IllegalParameter;
            var x = try x25519(share[0..32]);
            defer crypto.secureZero(u8, &x.secret);
            out.putShare(&.{&x.public});
            out.putSecret(&.{&x.secret});
        },
        .secp256r1 => {
            var e = try ecdh(P256, share);
            defer crypto.secureZero(u8, &e.secret);
            out.putShare(&.{&e.public});
            out.putSecret(&.{&e.secret});
        },
        .secp384r1 => {
            var e = try ecdh(P384, share);
            defer crypto.secureZero(u8, &e.secret);
            out.putShare(&.{&e.public});
            out.putSecret(&.{&e.secret});
        },
        .x25519_mlkem768 => {
            if (share.len != MlKem768.PublicKey.bytes_length + X25519.public_length) return error.IllegalParameter;
            var k = try encaps(MlKem768, share[0..MlKem768.PublicKey.bytes_length]);
            defer crypto.secureZero(u8, &k.shared_secret);
            var x = try x25519(share[MlKem768.PublicKey.bytes_length..][0..32]);
            defer crypto.secureZero(u8, &x.secret);
            out.putShare(&.{ &k.ciphertext, &x.public });
            out.putSecret(&.{ &k.shared_secret, &x.secret });
        },
        .secp256r1_mlkem768 => {
            if (share.len != p256_point + MlKem768.PublicKey.bytes_length) return error.IllegalParameter;
            var e = try ecdh(P256, share[0..p256_point]);
            defer crypto.secureZero(u8, &e.secret);
            var k = try encaps(MlKem768, share[p256_point..][0..MlKem768.PublicKey.bytes_length]);
            defer crypto.secureZero(u8, &k.shared_secret);
            out.putShare(&.{ &e.public, &k.ciphertext });
            out.putSecret(&.{ &e.secret, &k.shared_secret });
        },
        .secp384r1_mlkem1024 => {
            if (share.len != p384_point + MlKem1024.PublicKey.bytes_length) return error.IllegalParameter;
            var e = try ecdh(P384, share[0..p384_point]);
            defer crypto.secureZero(u8, &e.secret);
            var k = try encaps(MlKem1024, share[p384_point..][0..MlKem1024.PublicKey.bytes_length]);
            defer crypto.secureZero(u8, &k.shared_secret);
            out.putShare(&.{ &e.public, &k.ciphertext });
            out.putSecret(&.{ &e.secret, &k.shared_secret });
        },
    }
}

fn x25519(peer: *const [32]u8) Error!struct { public: [32]u8, secret: [32]u8 } {
    var kp = X25519.KeyPair.generate();
    defer crypto.secureZero(u8, &kp.secret_key);
    const s = X25519.scalarmult(kp.secret_key, peer.*) catch return error.IllegalParameter;
    return .{ .public = kp.public_key, .secret = s };
}

fn Ecdh(comptime C: type) type {
    return struct {
        public: [1 + 2 * C.Fe.encoded_length]u8,
        secret: [C.Fe.encoded_length]u8,
    };
}

fn ecdh(comptime C: type, peer: []const u8) Error!Ecdh(C) {
    if (peer.len != 1 + 2 * C.Fe.encoded_length or peer[0] != 0x04) return error.IllegalParameter;
    const q = C.fromSec1(peer) catch return error.IllegalParameter;
    var sk: [C.scalar.encoded_length]u8 = undefined;
    while (true) {
        crypto.random.bytes(&sk);
        _ = C.scalar.Scalar.fromBytes(sk, .big) catch continue;
        if (!std.mem.allEqual(u8, &sk, 0)) break;
    }
    defer crypto.secureZero(u8, &sk);
    const pub_point = C.basePoint.mul(sk, .big) catch return error.IllegalParameter;
    const shared = q.mul(sk, .big) catch return error.IllegalParameter;
    return .{ .public = pub_point.toUncompressedSec1(), .secret = shared.affineCoordinates().x.toBytes(.big) };
}

fn encaps(comptime K: type, key: *const [K.PublicKey.bytes_length]u8) Error!K.EncapsulatedSecret {
    const pk = K.PublicKey.fromBytes(key) catch return error.IllegalParameter;
    return pk.encaps(null);
}

test "kex: every group agrees with a client computing its side" {
    inline for (.{ Group.x25519, Group.secp256r1, Group.secp384r1, Group.x25519_mlkem768, Group.secp256r1_mlkem768, Group.secp384r1_mlkem1024 }) |g| {
        const x = X25519.KeyPair.generate();
        var p256_sk: [32]u8 = undefined;
        crypto.random.bytes(&p256_sk);
        const p256_pub = (try P256.basePoint.mul(p256_sk, .big)).toUncompressedSec1();
        var p384_sk: [48]u8 = undefined;
        crypto.random.bytes(&p384_sk);
        const p384_pub = (try P384.basePoint.mul(p384_sk, .big)).toUncompressedSec1();
        const k768 = MlKem768.KeyPair.generate();
        const k1024 = MlKem1024.KeyPair.generate();

        const share: []const u8 = switch (g) {
            .x25519 => &x.public_key,
            .secp256r1 => &p256_pub,
            .secp384r1 => &p384_pub,
            .x25519_mlkem768 => &(k768.public_key.toBytes() ++ x.public_key),
            .secp256r1_mlkem768 => &(p256_pub ++ k768.public_key.toBytes()),
            .secp384r1_mlkem1024 => &(p384_pub ++ k1024.public_key.toBytes()),
        };
        var a = Answer{};
        try answer(g, share, &a);
        const sv = a.share();
        var want: [max_secret]u8 = undefined;
        const want_len: usize = switch (g) {
            .x25519 => blk: {
                want[0..32].* = try X25519.scalarmult(x.secret_key, sv[0..32].*);
                break :blk 32;
            },
            .secp256r1 => blk: {
                want[0..32].* = (try (try P256.fromSec1(sv)).mul(p256_sk, .big)).affineCoordinates().x.toBytes(.big);
                break :blk 32;
            },
            .secp384r1 => blk: {
                want[0..48].* = (try (try P384.fromSec1(sv)).mul(p384_sk, .big)).affineCoordinates().x.toBytes(.big);
                break :blk 48;
            },
            .x25519_mlkem768 => blk: {
                want[0..32].* = try k768.secret_key.decaps(sv[0..MlKem768.ciphertext_length]);
                want[32..64].* = try X25519.scalarmult(x.secret_key, sv[MlKem768.ciphertext_length..][0..32].*);
                break :blk 64;
            },
            .secp256r1_mlkem768 => blk: {
                want[0..32].* = (try (try P256.fromSec1(sv[0..65])).mul(p256_sk, .big)).affineCoordinates().x.toBytes(.big);
                want[32..64].* = try k768.secret_key.decaps(sv[65..][0..MlKem768.ciphertext_length]);
                break :blk 64;
            },
            .secp384r1_mlkem1024 => blk: {
                want[0..48].* = (try (try P384.fromSec1(sv[0..97])).mul(p384_sk, .big)).affineCoordinates().x.toBytes(.big);
                want[48..80].* = try k1024.secret_key.decaps(sv[97..][0..MlKem1024.ciphertext_length]);
                break :blk 80;
            },
        };
        try std.testing.expectEqualSlices(u8, want[0..want_len], a.secret());
    }
}

test "kex: malformed client shares are refused" {
    var a = Answer{};
    try std.testing.expectError(error.IllegalParameter, answer(.x25519, &[_]u8{0} ** 31, &a));
    try std.testing.expectError(error.IllegalParameter, answer(.x25519, &[_]u8{0} ** 32, &a));
    var p = [_]u8{0x04} ++ [_]u8{0x01} ** 64;
    try std.testing.expectError(error.IllegalParameter, answer(.secp256r1, &p, &a));
    p[0] = 0x02;
    try std.testing.expectError(error.IllegalParameter, answer(.secp256r1, p[0..33], &a));
    const x = X25519.KeyPair.generate();
    const bad_key = [_]u8{0xff} ** MlKem768.PublicKey.bytes_length;
    try std.testing.expectError(error.IllegalParameter, answer(.x25519_mlkem768, &(bad_key ++ x.public_key), &a));
    try std.testing.expectError(error.IllegalParameter, answer(.x25519_mlkem768, &x.public_key, &a));
}
