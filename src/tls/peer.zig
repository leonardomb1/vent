//! The client's side of mutual TLS (RFC 8446 §4.4.2-4.4.3): its certificate chain
//! checked against the operator's CA file, and its CertificateVerify signature
//! checked against the leaf's key.
//!
//! A chain is walked leaf first. A certificate is trusted when the CA file holds
//! its issuer and that issuer signed it; else the next certificate the client sent
//! must be a CA (basicConstraints cA) that signed it, and so on, at most
//! `max_depth` deep. std's Certificate.verify checks names, dates and signatures
//! but not that an issuer is a CA, so without `x509.isCa` any client the CA
//! certified could certify clients of its own. Every certificate is parsed with
//! `x509.parse`, never std's, which trusts its input.
//!
//! CertificateVerify takes ECDSA P-256 and P-384, Ed25519, and RSA-PSS (the only
//! RSA form TLS 1.3 allows there); an RSA signature must be exactly the modulus
//! long, which std's PSS code assumes rather than checks.

const std = @import("std");
const Certificate = std.crypto.Certificate;
const x509 = @import("x509.zig");

pub const max_depth = 8;

/// The schemes vent asks a client to sign with, in its CertificateRequest.
pub const schemes = [_]u16{ 0x0403, 0x0503, 0x0807, 0x0804, 0x0805, 0x0806 };

pub const Error = error{ BadCertificate, UnsupportedCertificate, CertificateExpired, UnknownCa, DecryptError };

/// The leaf of `chain` (DER, leaf first) once the chain reaches `ca`.
pub fn verifyChain(ca: *const Certificate.Bundle, chain: []const []const u8, now: i64) Error!Certificate.Parsed {
    if (chain.len == 0 or chain.len > max_depth) return error.BadCertificate;
    const leaf = parse(chain[0]) orelse return error.BadCertificate;
    var cur = leaf;
    var i: usize = 0;
    while (true) : (i += 1) {
        if (ca.verify(cur, now)) |_| {
            return leaf;
        } else |e| switch (e) {
            error.CertificateIssuerNotFound => {},
            error.CertificateExpired, error.CertificateNotYetValid => return error.CertificateExpired,
            else => return error.BadCertificate,
        }
        if (i + 1 >= chain.len) return error.UnknownCa;
        const issuer = parse(chain[i + 1]) orelse return error.BadCertificate;
        if (!x509.isCa(issuer)) return error.BadCertificate;
        cur.verify(issuer, now) catch |e| return switch (e) {
            error.CertificateExpired, error.CertificateNotYetValid => error.CertificateExpired,
            else => error.BadCertificate,
        };
        cur = issuer;
    }
}

fn parse(bytes: []const u8) ?Certificate.Parsed {
    return x509.parse(bytes);
}

/// The leaf's common name: the name the keys file lists a certificate under.
pub fn name(leaf: Certificate.Parsed) []const u8 {
    return leaf.commonName();
}

/// Checks `sig`, made with `scheme`, over `content` against the leaf's key.
pub fn verifySignature(leaf: Certificate.Parsed, scheme: u16, sig: []const u8, content: []const u8) Error!void {
    const key = leaf.pubKey();
    switch (scheme) {
        0x0403, 0x0503 => {
            if (leaf.pub_key_algo != .X9_62_id_ecPublicKey) return error.DecryptError;
            switch (leaf.pub_key_algo.X9_62_id_ecPublicKey) {
                .X9_62_prime256v1 => if (scheme != 0x0403) return error.DecryptError else try ecdsa(std.crypto.sign.ecdsa.EcdsaP256Sha256, key, sig, content),
                .secp384r1 => if (scheme != 0x0503) return error.DecryptError else try ecdsa(std.crypto.sign.ecdsa.EcdsaP384Sha384, key, sig, content),
                else => return error.UnsupportedCertificate,
            }
        },
        0x0807 => {
            const E = std.crypto.sign.Ed25519;
            if (leaf.pub_key_algo != .curveEd25519 or key.len != E.PublicKey.encoded_length or sig.len != E.Signature.encoded_length) return error.DecryptError;
            const pk = E.PublicKey.fromBytes(key[0..32].*) catch return error.DecryptError;
            E.Signature.fromBytes(sig[0..64].*).verify(content, pk) catch return error.DecryptError;
        },
        0x0804 => try rsaPss(std.crypto.hash.sha2.Sha256, leaf, key, sig, content),
        0x0805 => try rsaPss(std.crypto.hash.sha2.Sha384, leaf, key, sig, content),
        0x0806 => try rsaPss(std.crypto.hash.sha2.Sha512, leaf, key, sig, content),
        else => return error.DecryptError,
    }
}

fn ecdsa(comptime S: type, key: []const u8, sig: []const u8, content: []const u8) Error!void {
    const pk = S.PublicKey.fromSec1(key) catch return error.DecryptError;
    const s = S.Signature.fromDer(sig) catch return error.DecryptError;
    s.verify(content, pk) catch return error.DecryptError;
}

fn rsaPss(comptime Hash: type, leaf: Certificate.Parsed, key: []const u8, sig: []const u8, content: []const u8) Error!void {
    if (leaf.pub_key_algo != .rsaEncryption) return error.DecryptError;
    const rsa = Certificate.rsa;
    const parts = rsa.PublicKey.parseDer(key) catch return error.BadCertificate;
    switch (parts.modulus.len) {
        inline 256, 384, 512 => |n| {
            if (sig.len != n) return error.DecryptError;
            const pk = rsa.PublicKey.fromBytes(parts.exponent, parts.modulus) catch return error.BadCertificate;
            rsa.PSSSignature.verify(n, sig[0..n].*, content, pk, Hash) catch return error.DecryptError;
        },
        else => return error.UnsupportedCertificate,
    }
}

const dir = "tests/tls/clients/";

fn loadCa(gpa: std.mem.Allocator) !Certificate.Bundle {
    var b = Certificate.Bundle{};
    try b.addCertsFromFilePath(gpa, std.fs.cwd(), dir ++ "client-ca.crt");
    return b;
}

fn pemChain(a: std.mem.Allocator, path: []const u8) ![]const []const u8 {
    const text = try std.fs.cwd().readFileAlloc(a, path, 1 << 20);
    var out: std.ArrayList([]const u8) = .empty;
    var rest = text;
    const begin = "-----BEGIN CERTIFICATE-----";
    const end = "-----END CERTIFICATE-----";
    while (std.mem.indexOf(u8, rest, begin)) |b| {
        const e = std.mem.indexOfPos(u8, rest, b, end) orelse break;
        const body = rest[b + begin.len .. e];
        const dec = std.base64.standard.decoderWithIgnore(" \t\r\n");
        const buf = try a.alloc(u8, body.len);
        const n = try dec.decode(buf, body);
        try out.append(a, buf[0..n]);
        rest = rest[e + end.len ..];
    }
    return out.items;
}

test "peer.verifyChain: direct, through an intermediate, and the refusals" {
    const gpa = std.testing.allocator;
    var ca = try loadCa(gpa);
    defer ca.deinit(gpa);
    var ar = std.heap.ArenaAllocator.init(gpa);
    defer ar.deinit();
    const a = ar.allocator();
    const now = std.time.timestamp();
    for ([_][]const u8{ "alice.crt", "bob.crt", "carol.crt", "dave.crt", "frank-chain.crt" }) |f| {
        const leaf = try verifyChain(&ca, try pemChain(a, try std.fmt.allocPrint(a, dir ++ "{s}", .{f})), now);
        try std.testing.expect(name(leaf).len > 0);
    }
    try std.testing.expectEqualStrings("frank", name(try verifyChain(&ca, try pemChain(a, dir ++ "frank-chain.crt"), now)));
    try std.testing.expectError(error.UnknownCa, verifyChain(&ca, try pemChain(a, dir ++ "frank.crt"), now));
    try std.testing.expectError(error.UnknownCa, verifyChain(&ca, try pemChain(a, dir ++ "mallory.crt"), now));
    try std.testing.expectError(error.CertificateExpired, verifyChain(&ca, try pemChain(a, dir ++ "erin.crt"), now));
    try std.testing.expectError(error.BadCertificate, verifyChain(&ca, try pemChain(a, dir ++ "grace-chain.crt"), now));
    try std.testing.expectError(error.BadCertificate, verifyChain(&ca, &.{"not a certificate"}, now));
}

test "peer.verifySignature: each key type, and a signature by another key or scheme" {
    const gpa = std.testing.allocator;
    const identity = @import("identity.zig");
    var ar = std.heap.ArenaAllocator.init(gpa);
    defer ar.deinit();
    const a = ar.allocator();
    const cases = [_]struct { []const u8, u16 }{ .{ "alice", 0x0403 }, .{ "bob", 0x0503 }, .{ "carol", 0x0807 } };
    for (cases) |c| {
        var why = identity.Refusal{};
        var id = try identity.load(gpa, try std.fmt.allocPrint(a, dir ++ "{s}.crt", .{c[0]}), try std.fmt.allocPrint(a, dir ++ "{s}.key", .{c[0]}), &why);
        defer id.deinit();
        var sig_buf: [identity.max_signature]u8 = undefined;
        const sig = try id.sign("transcript", &sig_buf);
        const leaf = x509.parse(id.chain[0]).?;
        try verifySignature(leaf, c[1], sig, "transcript");
        try std.testing.expectError(error.DecryptError, verifySignature(leaf, c[1], sig, "transcripT"));
        try std.testing.expectError(error.DecryptError, verifySignature(leaf, 0x0601, sig, "transcript"));
    }
    var why = identity.Refusal{};
    var alice = try identity.load(gpa, dir ++ "alice.crt", dir ++ "alice.key", &why);
    defer alice.deinit();
    const dave = x509.parse((try pemChain(a, dir ++ "dave.crt"))[0]).?;
    try std.testing.expectError(error.DecryptError, verifySignature(dave, 0x0804, "short", "transcript"));
    try std.testing.expectError(error.DecryptError, verifySignature(dave, 0x0403, "x", "transcript"));
}
