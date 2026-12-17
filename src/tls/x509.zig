//! Certificates from the network, parsed with every bound checked. std's
//! `Certificate.parse` trusts its input: `der.Element.parse` reads and slices
//! wherever a length points, so a client's malformed certificate would read past
//! its buffer. `parse` walks the same fields as std's, each element checked to lie
//! inside its parent, and returns std's `Parsed`, so std's verification can be
//! used on it: `Parsed.verify` checks names, dates and signatures, and the RSA key
//! it decodes there was checked here too, as are the subjectAltName names
//! `verifyHostName` walks. A certificate `parse` accepts is one std's own parse
//! also reads in bounds: the walk mirrors std's, every loop included. Every
//! certificate vent reads goes through `parse`, its own included.
//!
//! `isCa` reads basicConstraints, which std ignores; with it a chain step can
//! refuse an issuer that is no CA. Both come from basalt's src/net/trust.zig.

const std = @import("std");
const Certificate = std.crypto.Certificate;
const der = Certificate.der;

/// The parts std reads of a DER certificate, each bounds-checked; null when any
/// is malformed or missing.
pub fn parse(bytes: []const u8) ?Certificate.Parsed {
    return parseChecked(bytes) catch null;
}

fn parseChecked(b: []const u8) !Certificate.Parsed {
    if (b.len > std.math.maxInt(u32)) return error.Malformed;
    const n: u32 = @intCast(b.len);
    const cert = try element(b, 0, n);
    if (cert.identifier.tag != .sequence or cert.slice.end != n) return error.Malformed;
    const tbs = try element(b, cert.slice.start, cert.slice.end);
    if (tbs.identifier.tag != .sequence) return error.Malformed;
    const first = try element(b, tbs.slice.start, tbs.slice.end);
    const version = try Certificate.parseVersion(b, first);
    const serial = if (@as(u8, @bitCast(first.identifier)) == 0xa0) try element(b, first.slice.end, tbs.slice.end) else first;
    const tbs_sig = try element(b, serial.slice.end, tbs.slice.end);
    const issuer = try element(b, tbs_sig.slice.end, tbs.slice.end);
    const validity = try element(b, issuer.slice.end, tbs.slice.end);
    const not_before = try element(b, validity.slice.start, validity.slice.end);
    const not_after = try element(b, not_before.slice.end, validity.slice.end);
    const subject = try element(b, validity.slice.end, tbs.slice.end);
    if (issuer.identifier.tag != .sequence or subject.identifier.tag != .sequence or validity.identifier.tag != .sequence) return error.Malformed;
    const cv = Certificate{ .buffer = b, .index = 0 };

    const spki = try element(b, subject.slice.end, tbs.slice.end);
    const alg_id = try element(b, spki.slice.start, spki.slice.end);
    const alg_oid = try element(b, alg_id.slice.start, alg_id.slice.end);
    const pub_key_algo: Certificate.Parsed.PubKeyAlgo = switch (try Certificate.parseAlgorithmCategory(b, alg_oid)) {
        inline else => |tag| @unionInit(Certificate.Parsed.PubKeyAlgo, @tagName(tag), {}),
        .X9_62_id_ecPublicKey => .{ .X9_62_id_ecPublicKey = try Certificate.parseNamedCurve(b, try element(b, alg_oid.slice.end, alg_id.slice.end)) },
    };
    const pub_key = try bitString(b, try element(b, alg_id.slice.end, spki.slice.end));
    if (pub_key_algo == .rsaEncryption) try rsaKey(b[pub_key.start..pub_key.end]);

    var common_name = der.Element.Slice.empty;
    var ni = subject.slice.start;
    while (ni < subject.slice.end) {
        const rdn = try element(b, ni, subject.slice.end);
        var ri = rdn.slice.start;
        while (ri < rdn.slice.end) {
            const atav = try element(b, ri, rdn.slice.end);
            var ai = atav.slice.start;
            while (ai < atav.slice.end) {
                const ty = try element(b, ai, atav.slice.end);
                const val = try element(b, ty.slice.end, atav.slice.end);
                ai = val.slice.end;
                if (Certificate.parseAttribute(b, ty)) |attr| {
                    if (attr == .commonName) common_name = val.slice;
                } else |_| {}
            }
            ri = atav.slice.end;
        }
        ni = rdn.slice.end;
    }

    const sig_algo = try element(b, tbs.slice.end, cert.slice.end);
    const algorithm = try Certificate.parseAlgorithm(b, try element(b, sig_algo.slice.start, sig_algo.slice.end));
    const sig = try bitString(b, try element(b, sig_algo.slice.end, cert.slice.end));

    var san = der.Element.Slice.empty;
    if (version != .v1 and spki.slice.end < tbs.slice.end) {
        const outer = try element(b, spki.slice.end, tbs.slice.end);
        if (outer.identifier.tag == .bitstring) {
            const exts = try element(b, outer.slice.start, outer.slice.end);
            var ei = exts.slice.start;
            while (ei < exts.slice.end) {
                const ext = try element(b, ei, exts.slice.end);
                ei = ext.slice.end;
                const oid = try element(b, ext.slice.start, ext.slice.end);
                const critical = try element(b, oid.slice.end, ext.slice.end);
                const value = if (critical.identifier.tag == .boolean) try element(b, critical.slice.end, ext.slice.end) else critical;
                if (Certificate.parseExtensionId(b, oid)) |id| {
                    if (id == .subject_alt_name) {
                        const names = try element(b, value.slice.start, value.slice.end);
                        var gi = names.slice.start;
                        while (gi < names.slice.end) gi = (try element(b, gi, names.slice.end)).slice.end;
                        san = value.slice;
                    }
                } else |_| {}
            }
        }
    }

    return .{
        .certificate = cv,
        .common_name_slice = common_name,
        .issuer_slice = issuer.slice,
        .subject_slice = subject.slice,
        .signature_slice = sig,
        .signature_algorithm = algorithm,
        .message_slice = .{ .start = cert.slice.start, .end = tbs.slice.end },
        .pub_key_algo = pub_key_algo,
        .pub_key_slice = pub_key,
        .validity = .{ .not_before = try Certificate.parseTime(cv, not_before), .not_after = try Certificate.parseTime(cv, not_after) },
        .subject_alt_name_slice = san,
        .version = version,
    };
}

/// A BIT STRING's bits, after its unused-bits byte, which must be 0.
fn bitString(b: []const u8, e: der.Element) !der.Element.Slice {
    if (e.identifier.tag != .bitstring or e.slice.end == e.slice.start or b[e.slice.start] != 0) return error.Malformed;
    return .{ .start = e.slice.start + 1, .end = e.slice.end };
}

/// An RSAPublicKey (RFC 8017 A.1.1): SEQUENCE { modulus INTEGER, publicExponent
/// INTEGER } filling the key, as std's `rsa.PublicKey.parseDer` will read it.
fn rsaKey(k: []const u8) !void {
    if (k.len > std.math.maxInt(u32)) return error.Malformed;
    const n: u32 = @intCast(k.len);
    const seq = try element(k, 0, n);
    if (seq.identifier.tag != .sequence or seq.slice.end != n) return error.Malformed;
    const modulus = try element(k, seq.slice.start, seq.slice.end);
    const exponent = try element(k, modulus.slice.end, seq.slice.end);
    if (modulus.identifier.tag != .integer or exponent.identifier.tag != .integer or exponent.slice.end != seq.slice.end) return error.Malformed;
    if (modulus.slice.end == modulus.slice.start or exponent.slice.end == exponent.slice.start) return error.Malformed;
}

/// Whether `p` asserts cA in a basicConstraints extension; a v1 certificate, one
/// without the extension, or one that cannot be read is no CA.
pub fn isCa(p: Certificate.Parsed) bool {
    return caFlag(p) catch false;
}

const basic_constraints_oid = [_]u8{ 0x55, 0x1d, 0x13 };

fn caFlag(p: Certificate.Parsed) !bool {
    if (p.version != .v3) return false;
    const bytes = p.certificate.buffer;
    const tbs_end = p.message_slice.end;
    var i = p.pub_key_slice.end;
    while (i < tbs_end) {
        const outer = try element(bytes, i, tbs_end);
        i = outer.slice.end;
        if (outer.identifier.class != .context_specific or outer.identifier.tag != .bitstring) continue;
        const exts = try element(bytes, outer.slice.start, outer.slice.end);
        var e = exts.slice.start;
        while (e < exts.slice.end) {
            const ext = try element(bytes, e, exts.slice.end);
            e = ext.slice.end;
            const oid = try element(bytes, ext.slice.start, ext.slice.end);
            if (!std.mem.eql(u8, bytes[oid.slice.start..oid.slice.end], &basic_constraints_oid)) continue;
            var value = try element(bytes, oid.slice.end, ext.slice.end);
            if (value.identifier.tag == .boolean) value = try element(bytes, value.slice.end, ext.slice.end);
            const seq = try element(bytes, value.slice.start, value.slice.end);
            if (seq.slice.start == seq.slice.end) return false;
            const ca = try element(bytes, seq.slice.start, seq.slice.end);
            return ca.identifier.tag == .boolean and ca.slice.end - ca.slice.start == 1 and bytes[ca.slice.start] != 0;
        }
        return false;
    }
    return false;
}

/// A DER element at `i` whose header and contents both end by `limit`.
fn element(bytes: []const u8, i: u32, limit: u32) !der.Element {
    if (limit > bytes.len or i >= limit or limit - i < 2) return error.CertificateFieldHasInvalidLength;
    const size = bytes[i + 1];
    if (size >> 7 != 0 and (size & 0x7F) > limit - i - 2) return error.CertificateFieldHasInvalidLength;
    const e = try der.Element.parse(bytes, i);
    if (e.slice.end < e.slice.start or e.slice.end > limit) return error.CertificateFieldHasInvalidLength;
    return e;
}

fn pemFirst(a: std.mem.Allocator, path: []const u8) ![]u8 {
    const text = try std.fs.cwd().readFileAlloc(a, path, 1 << 20);
    const begin = "-----BEGIN CERTIFICATE-----";
    const b = std.mem.indexOf(u8, text, begin) orelse return error.NoPem;
    const e = std.mem.indexOfPos(u8, text, b, "-----END CERTIFICATE-----") orelse return error.NoPem;
    const body = text[b + begin.len .. e];
    const buf = try a.alloc(u8, body.len);
    const n = try std.base64.standard.decoderWithIgnore(" \t\r\n").decode(buf, body);
    return buf[0..n];
}

test "x509.parse: what std parses, the same fields" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    for ([_][]const u8{ "tests/tls/p256.crt", "tests/tls/p384.crt", "tests/tls/ed25519.crt", "tests/tls/rsa.crt", "tests/tls/clients/dave.crt", "tests/tls/clients/int.crt" }) |path| {
        const d = try pemFirst(a, path);
        const mine = parse(d) orelse return error.TestRefused;
        const theirs = try (Certificate{ .buffer = d, .index = 0 }).parse();
        try std.testing.expectEqualSlices(u8, theirs.subject(), mine.subject());
        try std.testing.expectEqualSlices(u8, theirs.issuer(), mine.issuer());
        try std.testing.expectEqualSlices(u8, theirs.pubKey(), mine.pubKey());
        try std.testing.expectEqualSlices(u8, theirs.signature(), mine.signature());
        try std.testing.expectEqualSlices(u8, theirs.message(), mine.message());
        try std.testing.expectEqualSlices(u8, theirs.commonName(), mine.commonName());
        try std.testing.expectEqual(theirs.validity, mine.validity);
        try std.testing.expectEqual(theirs.signature_algorithm, mine.signature_algorithm);
    }
}

test "x509.parse: every truncation and many mutations are refused or parsed in bounds" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const d = try pemFirst(a, "tests/tls/clients/dave.crt");
    for (0..d.len) |n| try std.testing.expect(parse(d[0..n]) == null);
    try std.testing.expect(parse("not a certificate") == null);
    var prng = std.Random.DefaultPrng.init(0x509);
    const m = try a.alloc(u8, d.len);
    for (0..20_000) |_| {
        @memcpy(m, d);
        for (0..prng.random().uintLessThan(usize, 6) + 1) |_| m[prng.random().uintLessThan(usize, m.len)] = prng.random().int(u8);
        if (parse(m)) |p| _ = isCa(p);
    }
}

test "x509.parse: on what it accepts, std's parse, verifyHostName and parseDer read in bounds" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var prng = std.Random.DefaultPrng.init(0x5a7);
    const files = [_][]const u8{ "tests/tls/p256.crt", "tests/tls/p384.crt", "tests/tls/ed25519.crt", "tests/tls/rsa.crt", "tests/tls/clients/dave.crt", "tests/tls/clients/int.crt" };
    for (files) |path| {
        const d = try pemFirst(a, path);
        const m = try a.alloc(u8, d.len);
        for (0..10_000) |_| {
            @memcpy(m, d);
            for (0..prng.random().uintLessThan(usize, 6) + 1) |_| m[prng.random().uintLessThan(usize, m.len)] = prng.random().int(u8);
            const mine = parse(m) orelse continue;
            const theirs = (Certificate{ .buffer = m, .index = 0 }).parse() catch continue;
            theirs.verifyHostName("localhost") catch {};
            if (mine.pub_key_algo == .rsaEncryption) _ = Certificate.rsa.PublicKey.parseDer(mine.pubKey()) catch {};
            _ = isCa(mine);
        }
    }
}

test "x509.isCa: the CA and the intermediate are, leaves and the non-CA are not" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    try std.testing.expect(isCa(parse(try pemFirst(a, "tests/tls/clients/client-ca.crt")).?));
    try std.testing.expect(isCa(parse(try pemFirst(a, "tests/tls/clients/int.crt")).?));
    try std.testing.expect(!isCa(parse(try pemFirst(a, "tests/tls/clients/alice.crt")).?));
    try std.testing.expect(!isCa(parse(try pemFirst(a, "tests/tls/clients/notca.crt")).?));
}
