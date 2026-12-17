//! The server's identity: its certificate chain and the private key of the leaf,
//! from PEM files. Keys are ECDSA P-256 or P-384 (PKCS#8 or SEC1 "EC PRIVATE
//! KEY") or Ed25519 (PKCS#8). Refused at load, each with what to do instead: an RSA
//! key (std signs no RSA), an encrypted key, a key that is not the leaf's, and a
//! leaf that is not valid now. The chain goes out as the file holds it, leaf first.
//!
//! `sign` makes a CertificateVerify signature (RFC 8446 §4.4.3); ECDSA signs with
//! RFC 6979 nonces hedged with fresh randomness, so a weak RNG never repeats a
//! nonce and a fault never leaks the key through determinism alone. ECDSA
//! signatures are written in DER here: std's `toDer` keeps an integer's leading
//! zero bytes, which DER forbids and OpenSSL refuses, about one signature in 128.

const std = @import("std");
const crypto = std.crypto;
const Certificate = crypto.Certificate;

const P256 = crypto.sign.ecdsa.EcdsaP256Sha256;
const P384 = crypto.sign.ecdsa.EcdsaP384Sha384;
const Ed25519 = crypto.sign.Ed25519;

pub const Scheme = enum(u16) {
    ecdsa_secp256r1_sha256 = 0x0403,
    ecdsa_secp384r1_sha384 = 0x0503,
    ed25519 = 0x0807,
};

pub const max_signature = P384.Signature.der_encoded_length_max;

/// The most chain bytes taken: a chain longer than this is misconfigured, and the
/// server flight then always fits one fixed buffer.
pub const max_chain = 24 << 10;

const Key = union(enum) {
    p256: P256.KeyPair,
    p384: P384.KeyPair,
    ed25519: Ed25519.KeyPair,
};

pub const Identity = struct {
    /// Handshakes using it, counted by the tls.Config that serves it, under its lock.
    holders: u32 = 0,
    arena: std.heap.ArenaAllocator,
    chain: []const []const u8,
    key: Key,
    scheme: Scheme,
    not_after: u64,

    pub fn deinit(self: *Identity) void {
        crypto.secureZero(u8, std.mem.asBytes(&self.key));
        self.arena.deinit();
    }

    /// A CertificateVerify signature over `content`, into `out`.
    pub fn sign(self: *const Identity, content: []const u8, out: *[max_signature]u8) ![]const u8 {
        switch (self.key) {
            .p256 => |kp| {
                var noise: [P256.noise_length]u8 = undefined;
                crypto.random.bytes(&noise);
                const sig = try kp.sign(content, noise);
                return ecdsaDer(&sig.r, &sig.s, out);
            },
            .p384 => |kp| {
                var noise: [P384.noise_length]u8 = undefined;
                crypto.random.bytes(&noise);
                const sig = try kp.sign(content, noise);
                return ecdsaDer(&sig.r, &sig.s, out);
            },
            .ed25519 => |kp| {
                const sig = try kp.sign(content, null);
                out[0..64].* = sig.toBytes();
                return out[0..64];
            },
        }
    }
};

/// An ECDSA signature as DER `SEQUENCE { INTEGER r, INTEGER s }`, each integer
/// minimal: no leading zero byte, and one 0x00 when its top bit is set.
fn ecdsaDer(r: []const u8, s: []const u8, out: *[max_signature]u8) []const u8 {
    var len: usize = 2;
    for ([_][]const u8{ r, s }) |v| {
        const lead = std.mem.indexOfNone(u8, v, &.{0}) orelse v.len - 1;
        const digits = v[lead..];
        const pad: usize = @intFromBool(digits[0] & 0x80 != 0);
        out[len] = 0x02;
        out[len + 1] = @intCast(pad + digits.len);
        len += 2;
        if (pad == 1) {
            out[len] = 0;
            len += 1;
        }
        @memcpy(out[len..][0..digits.len], digits);
        len += digits.len;
    }
    out[0] = 0x30;
    out[1] = @intCast(len - 2);
    return out[0..len];
}

test "identity.ecdsaDer: minimal integers, whatever r and s start with" {
    var out: [max_signature]u8 = undefined;
    const zeros = [_]u8{0} ** 31 ++ [_]u8{5};
    const high = [_]u8{0x80} ++ [_]u8{1} ** 31;
    try std.testing.expectEqualSlices(u8, &([_]u8{ 0x30, 0x26, 0x02, 0x01, 0x05, 0x02, 0x21, 0x00 } ++ high), ecdsaDer(&zeros, &high, &out));
    var why = Refusal{};
    var id = try load(std.testing.allocator, dir ++ "p256.crt", dir ++ "p256.key", &why);
    defer id.deinit();
    for (0..300) |i| {
        var msg: [8]u8 = undefined;
        std.mem.writeInt(u64, &msg, i, .little);
        const der = try id.sign(&msg, &out);
        var at: usize = 2;
        for (0..2) |_| {
            const n = der[at + 1];
            const v = der[at + 2 ..][0..n];
            try std.testing.expect(v[0] != 0 or (n > 1 and v[1] & 0x80 != 0));
            try std.testing.expect(v[0] & 0x80 == 0);
            at += 2 + n;
        }
        try (try P256.Signature.fromDer(der)).verify(&msg, id.key.p256.public_key);
    }
}

/// Why a load was refused, for the operator.
pub const Refusal = struct {
    buf: [512]u8 = undefined,
    msg: []const u8 = "",
};

pub fn load(gpa: std.mem.Allocator, cert_path: []const u8, key_path: []const u8, why: *Refusal) !Identity {
    var id = Identity{ .arena = .init(gpa), .chain = &.{}, .key = undefined, .scheme = undefined, .not_after = 0 };
    errdefer id.arena.deinit();
    const a = id.arena.allocator();
    const cert_pem = std.fs.cwd().readFileAlloc(a, cert_path, 1 << 20) catch |e| return refuse(why, "cannot read the certificate `{s}`: {s}", .{ cert_path, @errorName(e) });
    const key_pem = std.fs.cwd().readFileAlloc(a, key_path, 1 << 20) catch |e| return refuse(why, "cannot read the key `{s}`: {s}", .{ key_path, @errorName(e) });
    defer crypto.secureZero(u8, key_pem);

    var chain: std.ArrayList([]const u8) = .empty;
    var it = Pem{ .text = cert_pem };
    while (try it.next(a)) |blk| if (std.mem.eql(u8, blk.label, "CERTIFICATE")) try chain.append(a, blk.der);
    if (chain.items.len == 0) return refuse(why, "`{s}` holds no PEM CERTIFICATE block", .{cert_path});
    var chain_bytes: usize = 0;
    for (chain.items) |c| chain_bytes += c.len;
    if (chain_bytes > max_chain) return refuse(why, "the chain in `{s}` is {d} bytes, past 24 KiB; send the leaf and its intermediates only", .{ cert_path, chain_bytes });
    id.chain = chain.items;

    const leaf = (Certificate{ .buffer = chain.items[0], .index = 0 }).parse() catch return refuse(why, "the first certificate in `{s}` cannot be parsed", .{cert_path});
    const now: u64 = @intCast(std.time.timestamp());
    if (now < leaf.validity.not_before or now > leaf.validity.not_after)
        return refuse(why, "the certificate in `{s}` is not valid now (valid from {d} to {d}, Unix seconds); renew it", .{ cert_path, leaf.validity.not_before, leaf.validity.not_after });
    id.not_after = leaf.validity.not_after;

    var kit = Pem{ .text = key_pem, .wipe = true };
    defer if (kit.last) |l| crypto.secureZero(u8, l);
    const key_blk = while (try kit.next(a)) |blk| {
        if (!std.mem.eql(u8, blk.label, "EC PARAMETERS")) break blk;
    } else return refuse(why, "`{s}` holds no PEM private key", .{key_path});
    if (std.mem.eql(u8, key_blk.label, "ENCRYPTED PRIVATE KEY"))
        return refuse(why, "the key `{s}` is encrypted; give vent an unencrypted key in a file only its user can read", .{key_path});
    if (std.mem.eql(u8, key_blk.label, "RSA PRIVATE KEY"))
        return refuse(why, "the key `{s}` is RSA; vent takes ECDSA P-256 or P-384, or Ed25519 keys", .{key_path});
    var parsed = (if (std.mem.eql(u8, key_blk.label, "EC PRIVATE KEY"))
        sec1(key_blk.der)
    else if (std.mem.eql(u8, key_blk.label, "PRIVATE KEY"))
        pkcs8(key_blk.der)
    else
        return refuse(why, "`{s}` holds a `{s}` block, not a private key", .{ key_path, key_blk.label })) catch |e| switch (e) {
        error.Rsa => return refuse(why, "the key `{s}` is RSA; vent takes ECDSA P-256 or P-384, or Ed25519 keys", .{key_path}),
        error.Curve => return refuse(why, "the key `{s}` is on a curve vent does not take; use P-256, P-384 or Ed25519", .{key_path}),
        else => return refuse(why, "the key `{s}` cannot be parsed", .{key_path}),
    };
    defer crypto.secureZero(u8, std.mem.asBytes(&parsed));
    id.key = parsed;
    errdefer crypto.secureZero(u8, std.mem.asBytes(&id.key));

    const cert_pub = leaf.pubKey();
    const matches = switch (parsed) {
        .p256 => |kp| leaf.pub_key_algo == .X9_62_id_ecPublicKey and leaf.pub_key_algo.X9_62_id_ecPublicKey == .X9_62_prime256v1 and samePoint(P256, cert_pub, kp.public_key),
        .p384 => |kp| leaf.pub_key_algo == .X9_62_id_ecPublicKey and leaf.pub_key_algo.X9_62_id_ecPublicKey == .secp384r1 and samePoint(P384, cert_pub, kp.public_key),
        .ed25519 => |kp| leaf.pub_key_algo == .curveEd25519 and std.mem.eql(u8, cert_pub, &kp.public_key.toBytes()),
    };
    if (!matches) return refuse(why, "the key `{s}` is not the key of the certificate `{s}`", .{ key_path, cert_path });
    id.scheme = switch (parsed) {
        .p256 => .ecdsa_secp256r1_sha256,
        .p384 => .ecdsa_secp384r1_sha384,
        .ed25519 => .ed25519,
    };
    return id;
}

fn refuse(why: *Refusal, comptime fmt: []const u8, args: anytype) error{Refused} {
    why.msg = std.fmt.bufPrint(&why.buf, fmt, args) catch "the identity was refused";
    return error.Refused;
}

fn samePoint(comptime S: type, cert_pub: []const u8, mine: S.PublicKey) bool {
    const theirs = S.PublicKey.fromSec1(cert_pub) catch return false;
    return std.mem.eql(u8, &theirs.toUncompressedSec1(), &mine.toUncompressedSec1());
}

/// PEM blocks: `-----BEGIN <label>-----`, base64, `-----END <label>-----`.
const Pem = struct {
    text: []const u8,
    pos: usize = 0,
    /// Zero each decoded block once the next is asked for: for key files.
    wipe: bool = false,
    last: ?[]u8 = null,

    const Block = struct { label: []const u8, der: []u8 };

    fn next(self: *Pem, a: std.mem.Allocator) !?Block {
        const begin = "-----BEGIN ";
        const at = std.mem.indexOfPos(u8, self.text, self.pos, begin) orelse return null;
        const label_start = at + begin.len;
        const label_end = std.mem.indexOfPos(u8, self.text, label_start, "-----") orelse return error.BadPem;
        const label = self.text[label_start..label_end];
        const end_marker = try std.fmt.allocPrint(a, "-----END {s}-----", .{label});
        const body_start = label_end + 5;
        const end = std.mem.indexOfPos(u8, self.text, body_start, end_marker) orelse return error.BadPem;
        self.pos = end + end_marker.len;
        const body = self.text[body_start..end];
        const dec = std.base64.standard.decoderWithIgnore(" \t\r\n");
        if (self.wipe) if (self.last) |l| crypto.secureZero(u8, l);
        const buf = try a.alloc(u8, body.len);
        if (self.wipe) self.last = buf;
        const n = dec.decode(buf, body) catch return error.BadPem;
        return .{ .label = label, .der = buf[0..n] };
    }
};

/// One DER element: its tag and contents.
const Tlv = struct { tag: u8, value: []const u8 };

const Der = struct {
    buf: []const u8,
    pos: usize = 0,

    fn next(self: *Der) !Tlv {
        if (self.buf.len - self.pos < 2) return error.BadDer;
        const tag = self.buf[self.pos];
        var len: usize = self.buf[self.pos + 1];
        self.pos += 2;
        if (len & 0x80 != 0) {
            const n = len & 0x7f;
            if (n == 0 or n > 4 or self.buf.len - self.pos < n) return error.BadDer;
            len = 0;
            for (self.buf[self.pos..][0..n]) |b| len = (len << 8) | b;
            self.pos += n;
        }
        if (self.buf.len - self.pos < len) return error.BadDer;
        const v = self.buf[self.pos .. self.pos + len];
        self.pos += len;
        return .{ .tag = tag, .value = v };
    }

    fn expect(self: *Der, tag: u8) ![]const u8 {
        const t = try self.next();
        if (t.tag != tag) return error.BadDer;
        return t.value;
    }

    fn done(self: *const Der) bool {
        return self.pos == self.buf.len;
    }
};

const oid_ec = [_]u8{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01 };
const oid_p256 = [_]u8{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07 };
const oid_p384 = [_]u8{ 0x2b, 0x81, 0x04, 0x00, 0x22 };
const oid_ed25519 = [_]u8{ 0x2b, 0x65, 0x70 };
const oid_rsa = [_]u8{ 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01 };

const KeyError = error{ BadDer, Rsa, Curve, IdentityElement, NonCanonical, InvalidEncoding, NotSquare };

/// SEC1 ECPrivateKey (RFC 5915): the curve from the [0] parameters, or from the
/// key's length when they are left out.
fn sec1(der: []const u8) KeyError!Key {
    return sec1With(der, null);
}

fn sec1With(der: []const u8, curve_oid: ?[]const u8) KeyError!Key {
    var top = Der{ .buf = der };
    var seq = Der{ .buf = try top.expect(0x30) };
    _ = try seq.expect(0x02);
    const d = try seq.expect(0x04);
    var curve = curve_oid;
    while (!seq.done()) {
        const t = try seq.next();
        if (t.tag == 0xa0) {
            var p = Der{ .buf = t.value };
            curve = try p.expect(0x06);
        }
    }
    const c = curve orelse (if (d.len == 32) &oid_p256 else if (d.len == 48) &oid_p384 else return error.Curve);
    if (std.mem.eql(u8, c, &oid_p256) and d.len == 32)
        return .{ .p256 = try P256.KeyPair.fromSecretKey(try P256.SecretKey.fromBytes(d[0..32].*)) };
    if (std.mem.eql(u8, c, &oid_p384) and d.len == 48)
        return .{ .p384 = try P384.KeyPair.fromSecretKey(try P384.SecretKey.fromBytes(d[0..48].*)) };
    return error.Curve;
}

/// PKCS#8 PrivateKeyInfo (RFC 5208, 5958): an EC key (SEC1 inside) or Ed25519.
fn pkcs8(der: []const u8) KeyError!Key {
    var top = Der{ .buf = der };
    var seq = Der{ .buf = try top.expect(0x30) };
    _ = try seq.expect(0x02);
    var alg = Der{ .buf = try seq.expect(0x30) };
    const oid = try alg.expect(0x06);
    const priv = try seq.expect(0x04);
    if (std.mem.eql(u8, oid, &oid_rsa)) return error.Rsa;
    if (std.mem.eql(u8, oid, &oid_ed25519)) {
        var inner = Der{ .buf = priv };
        const seed = try inner.expect(0x04);
        if (seed.len != 32) return error.BadDer;
        return .{ .ed25519 = try Ed25519.KeyPair.generateDeterministic(seed[0..32].*) };
    }
    if (std.mem.eql(u8, oid, &oid_ec)) {
        const curve = alg.expect(0x06) catch return error.Curve;
        return sec1With(priv, curve);
    }
    return error.Curve;
}

const dir = "tests/tls/";

fn expectRefused(comptime cert: []const u8, key: []const u8, want: []const u8) !void {
    var why = Refusal{};
    if (load(std.testing.allocator, dir ++ "" ++ cert, key, &why)) |id| {
        var i = id;
        i.deinit();
        return error.TestExpectedRefusal;
    } else |e| {
        try std.testing.expectEqual(error.Refused, e);
        if (std.mem.indexOf(u8, why.msg, want) == null) {
            std.debug.print("refusal: {s}\n", .{why.msg});
            return error.TestWrongRefusal;
        }
    }
}

test "identity.load: P-256 in both key forms, P-384, Ed25519, and a chain" {
    const cases = [_]struct { []const u8, []const u8, Scheme, usize }{
        .{ "p256.crt", "p256.key", .ecdsa_secp256r1_sha256, 1 },
        .{ "p256.crt", "p256-sec1.key", .ecdsa_secp256r1_sha256, 1 },
        .{ "p384.crt", "p384.key", .ecdsa_secp384r1_sha384, 1 },
        .{ "ed25519.crt", "ed25519.key", .ed25519, 1 },
        .{ "chain.crt", "leaf.key", .ecdsa_secp256r1_sha256, 2 },
    };
    for (cases) |c| {
        var why = Refusal{};
        var paths: [2][64]u8 = undefined;
        const cert = try std.fmt.bufPrint(&paths[0], dir ++ "{s}", .{c[0]});
        const key = try std.fmt.bufPrint(&paths[1], dir ++ "{s}", .{c[1]});
        var id = load(std.testing.allocator, cert, key, &why) catch |e| {
            std.debug.print("{s}: {s}\n", .{ c[0], why.msg });
            return e;
        };
        defer id.deinit();
        try std.testing.expectEqual(c[2], id.scheme);
        try std.testing.expectEqual(c[3], id.chain.len);
        var sig: [max_signature]u8 = undefined;
        const s = try id.sign("content", &sig);
        switch (id.key) {
            .p256 => |kp| try (try P256.Signature.fromDer(s)).verify("content", kp.public_key),
            .p384 => |kp| try (try P384.Signature.fromDer(s)).verify("content", kp.public_key),
            .ed25519 => |kp| try Ed25519.Signature.fromBytes(s[0..64].*).verify("content", kp.public_key),
        }
    }
}

test "identity.load: the refusals say what to do instead" {
    try expectRefused("rsa.crt", dir ++ "rsa.key", "is RSA");
    try expectRefused("p256.crt", dir ++ "p256-encrypted.key", "is encrypted");
    try expectRefused("p256.crt", dir ++ "p384.key", "is not the key of the certificate");
    try expectRefused("expired.crt", dir ++ "p256.key", "is not valid now");
    try expectRefused("p256.crt", dir ++ "missing.key", "cannot read the key");
    try expectRefused("p256.key", dir ++ "p256.key", "holds no PEM CERTIFICATE");
}
