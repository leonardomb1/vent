//! The client's side of mutual TLS (RFC 8446 §4.4.2-4.4.3): its certificate chain
//! checked against the operator's CA file, and its CertificateVerify signature
//! checked against the leaf's key.
//!
//! A chain is walked leaf first. A certificate is trusted when the CA file holds
//! its issuer and that issuer signed it; else the next certificate the client sent
//! must be a CA that signed it, and so on, at most `max_depth` deep. std's
//! Certificate.verify checks names, dates and signatures and nothing else, so
//! the rest of RFC 5280's path rules are checked here, from `x509.usage`:
//!   - the leaf is no CA; its keyUsage, if any, allows digitalSignature and its
//!     extendedKeyUsage, if any, clientAuth;
//!   - each issuer the client sends is a CA whose keyUsage, if any, allows
//!     keyCertSign, with no more CAs below it than its pathLenConstraint;
//!   - an extendedKeyUsage on an issuer must allow clientAuth too, as OpenSSL
//!     reads it;
//!   - nameConstraints and unknown critical extensions are refused, as vent
//!     cannot honour them, as are SHA-1 signatures and RSA issuers under 2048
//!     bits;
//!   - the CA file's certificate is trusted as the operator gave it, but its
//!     dates and pathLenConstraint hold, and `badAnchor` names one vent cannot
//!     honour at start.
//! Every certificate is parsed with `x509.parse`, never std's, which trusts its
//! input. A broken chain answers bad_certificate; a certificate vent will not
//! take, as OpenSSL answers a wrong purpose, unsupported_certificate.
//!
//! CertificateVerify takes ECDSA P-256 and P-384, Ed25519, and RSA-PSS (the only
//! RSA form TLS 1.3 allows there); an RSA signature must be exactly the modulus
//! long, and the modulus a whole number of bytes, which std's PSS code assumes
//! rather than checks.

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
    const lu = try usageOf(leaf);
    if (lu.ca or !lu.client_auth or !lu.allows(x509.digital_signature)) return error.UnsupportedCertificate;
    var cur = leaf;
    var i: usize = 0;
    while (true) : (i += 1) {
        if (try anchor(ca, cur)) |root| {
            const ru = try usageOf(root);
            if (ru.path_len) |n| if (i > n) return error.BadCertificate;
            try signedBy(cur, root, now);
            if (now < root.validity.not_before or now > root.validity.not_after) return error.CertificateExpired;
            return leaf;
        }
        if (i + 1 >= chain.len) return error.UnknownCa;
        const issuer = parse(chain[i + 1]) orelse return error.BadCertificate;
        const iu = try usageOf(issuer);
        if (!iu.ca or !iu.allows(x509.key_cert_sign)) return error.BadCertificate;
        if (iu.path_len) |n| if (i > n) return error.BadCertificate;
        if (!iu.client_auth) return error.UnsupportedCertificate;
        try signedBy(cur, issuer, now);
        cur = issuer;
    }
}

/// The CA file's certificate that issued `cert`, if it holds one by that name.
fn anchor(ca: *const Certificate.Bundle, cert: Certificate.Parsed) Error!?Certificate.Parsed {
    const at = ca.find(cert.issuer()) orelse return null;
    return parse(x509.span(ca.bytes.items, at) orelse return error.BadCertificate) orelse error.BadCertificate;
}

fn usageOf(p: Certificate.Parsed) Error!x509.Usage {
    return x509.usage(p) catch |e| switch (e) {
        error.Malformed => error.BadCertificate,
        error.NameConstraints, error.UnknownCritical => error.UnsupportedCertificate,
    };
}

/// Checks that `signer` signed `cert`, by an algorithm and key size vent takes.
fn signedBy(cert: Certificate.Parsed, signer: Certificate.Parsed, now: i64) Error!void {
    if (cert.signature_algorithm == .sha1WithRSAEncryption) return error.UnsupportedCertificate;
    if (signer.pub_key_algo == .rsaEncryption) {
        const parts = Certificate.rsa.PublicKey.parseDer(signer.pubKey()) catch return error.BadCertificate;
        if (parts.modulus.len < 256) return error.UnsupportedCertificate;
    }
    cert.verify(signer, now) catch |e| return switch (e) {
        error.CertificateExpired, error.CertificateNotYetValid => error.CertificateExpired,
        else => error.BadCertificate,
    };
}

fn parse(bytes: []const u8) ?Certificate.Parsed {
    return x509.parse(bytes);
}

/// A certificate in the CA file vent cannot honour, and why.
pub const BadAnchor = struct { name: []const u8, why: []const u8 };

/// The first certificate in `ca` that vent cannot read or whose constraints it
/// cannot honour; null when there is none.
pub fn badAnchor(ca: *const Certificate.Bundle) ?BadAnchor {
    var it = ca.map.valueIterator();
    while (it.next()) |at| {
        const bytes = x509.span(ca.bytes.items, at.*) orelse return .{ .name = "?", .why = "cannot be read" };
        const p = parse(bytes) orelse return .{ .name = "?", .why = "cannot be read" };
        _ = x509.usage(p) catch |e| return .{ .name = p.commonName(), .why = switch (e) {
            error.Malformed => "has an extension that cannot be read",
            error.NameConstraints => "has nameConstraints, which vent does not enforce",
            error.UnknownCritical => "has a critical extension vent does not know",
        } };
    }
    return null;
}

/// The leaf's common name: the name the keys file lists a certificate under;
/// empty when the subject holds none or more than one.
pub fn name(leaf: Certificate.Parsed) []const u8 {
    return x509.commonName(leaf) orelse "";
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
    if (parts.modulus.len == 0 or parts.modulus[0] < 0x80) return error.UnsupportedCertificate;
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

test "peer.verifyChain: what a chain must also meet: usage, path length, algorithms" {
    const gpa = std.testing.allocator;
    var ca = try loadCa(gpa);
    defer ca.deinit(gpa);
    var ar = std.heap.ArenaAllocator.init(gpa);
    defer ar.deinit();
    const a = ar.allocator();
    const now = std.time.timestamp();
    for ([_][]const u8{ "liam-chain.crt", "uma-chain.crt", "ruth.crt" }) |f|
        _ = try verifyChain(&ca, try pemChain(a, try std.fmt.allocPrint(a, dir ++ "{s}", .{f})), now);
    const refused = [_]struct { []const u8, Error }{
        .{ "int.crt", error.UnsupportedCertificate },
        .{ "client-ca.crt", error.UnsupportedCertificate },
        .{ "ivan.crt", error.UnsupportedCertificate },
        .{ "judy.crt", error.UnsupportedCertificate },
        .{ "nina.crt", error.UnsupportedCertificate },
        .{ "kate-chain.crt", error.BadCertificate },
        .{ "mike-chain.crt", error.BadCertificate },
        .{ "oscar-chain.crt", error.UnsupportedCertificate },
        .{ "pat-chain.crt", error.UnsupportedCertificate },
        .{ "quinn-chain.crt", error.UnsupportedCertificate },
    };
    for (refused) |c| {
        const got = verifyChain(&ca, try pemChain(a, try std.fmt.allocPrint(a, dir ++ "{s}", .{c[0]})), now);
        if (got) |_| {
            std.debug.print("{s} was accepted\n", .{c[0]});
            return error.TestAccepted;
        } else |e| if (e != c[1]) {
            std.debug.print("{s}: {s}, wanted {s}\n", .{ c[0], @errorName(e), @errorName(c[1]) });
            return error.TestWrongRefusal;
        }
    }

    var narrow = Certificate.Bundle{};
    defer narrow.deinit(gpa);
    try narrow.addCertsFromFilePath(gpa, std.fs.cwd(), dir ++ "int0.crt");
    try std.testing.expectError(error.BadCertificate, verifyChain(&narrow, (try pemChain(a, dir ++ "kate-chain.crt"))[0..2], now));
    _ = try verifyChain(&narrow, try pemChain(a, dir ++ "liam.crt"), now);
    var old = Certificate.Bundle{};
    defer old.deinit(gpa);
    try old.addCertsFromFilePath(gpa, std.fs.cwd(), dir ++ "old-ca.crt");
    _ = try verifyChain(&old, try pemChain(a, dir ++ "tom.crt"), now);
    const in_2031 = 1924992000;
    try std.testing.expectError(error.CertificateExpired, verifyChain(&old, try pemChain(a, dir ++ "tom.crt"), in_2031));
}

test "peer.name: one common name, or none when there are two" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    try std.testing.expectEqualStrings("alice", name(x509.parse((try pemChain(a, dir ++ "alice.crt"))[0]).?));
    try std.testing.expectEqualStrings("", name(x509.parse((try pemChain(a, dir ++ "sam.crt"))[0]).?));
}

test "peer.badAnchor: a CA file vent cannot honour is named at start" {
    const gpa = std.testing.allocator;
    var ok = try loadCa(gpa);
    defer ok.deinit(gpa);
    try std.testing.expect(badAnchor(&ok) == null);
    var nc = Certificate.Bundle{};
    defer nc.deinit(gpa);
    try nc.addCertsFromFilePath(gpa, std.fs.cwd(), dir ++ "nc.crt");
    const bad = badAnchor(&nc) orelse return error.TestAccepted;
    try std.testing.expectEqualStrings("vent test name-constrained CA", bad.name);
}

test "peer.verifySignature: an RSA key not a whole number of bytes long is refused, not asserted on" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const ruth = x509.parse((try pemChain(a, dir ++ "ruth.crt"))[0]).?;
    var sig = [_]u8{1} ** 256;
    sig[0] = 0;
    try std.testing.expectError(error.UnsupportedCertificate, verifySignature(ruth, 0x0804, &sig, "transcript"));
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
