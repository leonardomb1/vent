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
//! `usage` reads the extensions std ignores and a chain must honour (RFC 5280
//! §4.2): basicConstraints, keyUsage and extendedKeyUsage. It refuses what vent
//! cannot honour: nameConstraints, and any other extension marked critical.
//! `parse` and `element` come from basalt's src/net/trust.zig.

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
    if (pub_key.end != spki.slice.end) return error.Malformed;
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

/// The one commonName in `p`'s subject; null when there is none or more than
/// one, which readers may each take differently.
pub fn commonName(p: Certificate.Parsed) ?[]const u8 {
    const b = p.certificate.buffer;
    var found: ?[]const u8 = null;
    var ni = p.subject_slice.start;
    while (ni < p.subject_slice.end) {
        const rdn = element(b, ni, p.subject_slice.end) catch return null;
        ni = rdn.slice.end;
        var ri = rdn.slice.start;
        while (ri < rdn.slice.end) {
            const atav = element(b, ri, rdn.slice.end) catch return null;
            ri = atav.slice.end;
            const ty = element(b, atav.slice.start, atav.slice.end) catch return null;
            const val = element(b, ty.slice.end, atav.slice.end) catch return null;
            if (val.slice.end != atav.slice.end) return null;
            const attr = Certificate.parseAttribute(b, ty) catch continue;
            if (attr != .commonName) continue;
            if (found != null) return null;
            found = b[val.slice.start..val.slice.end];
        }
    }
    return found;
}

/// What a certificate's extensions allow. A field left at its default means the
/// certificate does not restrict it.
pub const Usage = struct {
    ca: bool = false,
    path_len: ?u32 = null,
    key_usage: ?u16 = null,
    client_auth: bool = true,

    /// Whether keyUsage, if present, holds `bit`.
    pub fn allows(u: Usage, bit: u16) bool {
        return if (u.key_usage) |k| k & bit != 0 else true;
    }
};

/// keyUsage bits (RFC 5280 §4.2.1.3), bit 0 first.
pub const digital_signature: u16 = 1 << 0;
pub const key_cert_sign: u16 = 1 << 5;

const Ext = enum { basic_constraints, key_usage, ext_key_usage, subject_alt_name, name_constraints };

const ext_oids = [_]struct { []const u8, Ext }{
    .{ &.{ 0x55, 0x1d, 0x13 }, .basic_constraints },
    .{ &.{ 0x55, 0x1d, 0x0f }, .key_usage },
    .{ &.{ 0x55, 0x1d, 0x25 }, .ext_key_usage },
    .{ &.{ 0x55, 0x1d, 0x11 }, .subject_alt_name },
    .{ &.{ 0x55, 0x1d, 0x1e }, .name_constraints },
};

/// id-kp-clientAuth (1.3.6.1.5.5.7.3.2) and anyExtendedKeyUsage (2.5.29.37.0).
const client_auth_oid = [_]u8{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02 };
const any_usage_oid = [_]u8{ 0x55, 0x1d, 0x25, 0x00 };

pub const UsageError = error{ Malformed, NameConstraints, UnknownCritical };

/// The constraints `p`'s extensions state. An extension read here that is
/// malformed or appears twice is Malformed; nameConstraints, which vent does not
/// enforce, and an unknown extension marked critical are refused by name.
pub fn usage(p: Certificate.Parsed) UsageError!Usage {
    return usageChecked(p) catch |e| switch (e) {
        error.NameConstraints, error.UnknownCritical => |r| r,
        else => error.Malformed,
    };
}

fn usageChecked(p: Certificate.Parsed) !Usage {
    var u = Usage{};
    if (p.version != .v3) return u;
    const b = p.certificate.buffer;
    const tbs_end = p.message_slice.end;
    var seen = std.EnumSet(Ext){};
    var last: u5 = 0;
    var i = p.pub_key_slice.end;
    while (i < tbs_end) {
        const outer = try element(b, i, tbs_end);
        i = outer.slice.end;
        const n = @intFromEnum(outer.identifier.tag);
        if (outer.identifier.class != .context_specific or n <= last or n > 3) return error.Malformed;
        last = n;
        if (n != 3) continue;
        const exts = try element(b, outer.slice.start, outer.slice.end);
        if (exts.identifier.tag != .sequence or exts.slice.end != outer.slice.end) return error.Malformed;
        var e = exts.slice.start;
        while (e < exts.slice.end) {
            const ext = try element(b, e, exts.slice.end);
            e = ext.slice.end;
            if (ext.identifier.tag != .sequence) return error.Malformed;
            const oid = try element(b, ext.slice.start, ext.slice.end);
            if (oid.identifier.tag != .object_identifier) return error.Malformed;
            var value = try element(b, oid.slice.end, ext.slice.end);
            var critical = false;
            if (value.identifier.tag == .boolean) {
                if (value.slice.end - value.slice.start != 1) return error.Malformed;
                critical = b[value.slice.start] != 0;
                value = try element(b, value.slice.end, ext.slice.end);
            }
            if (value.identifier.tag != .octetstring or value.slice.end != ext.slice.end) return error.Malformed;
            const id = for (ext_oids) |k| {
                if (std.mem.eql(u8, b[oid.slice.start..oid.slice.end], k[0])) break k[1];
            } else {
                if (critical) return error.UnknownCritical;
                continue;
            };
            if (seen.contains(id)) return error.Malformed;
            seen.insert(id);
            const v = b[value.slice.start..value.slice.end];
            switch (id) {
                .basic_constraints => try basicConstraints(v, &u),
                .key_usage => u.key_usage = try keyUsage(v),
                .ext_key_usage => u.client_auth = try extKeyUsage(v),
                .subject_alt_name => {},
                .name_constraints => return error.NameConstraints,
            }
        }
    }
    return u;
}

/// BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER OPTIONAL }
fn basicConstraints(v: []const u8, u: *Usage) !void {
    const n = try whole(v);
    const seq = try element(v, 0, n);
    if (seq.identifier.tag != .sequence or seq.slice.end != n) return error.Malformed;
    var j = seq.slice.start;
    if (j < n) {
        const e = try element(v, j, n);
        if (e.identifier.tag == .boolean) {
            if (e.slice.end - e.slice.start != 1) return error.Malformed;
            u.ca = v[e.slice.start] != 0;
            j = e.slice.end;
        }
    }
    if (j < n) {
        const e = try element(v, j, n);
        const len = e.slice.end - e.slice.start;
        if (e.identifier.tag != .integer or len == 0 or len > 3 or v[e.slice.start] & 0x80 != 0) return error.Malformed;
        var x: u32 = 0;
        for (v[e.slice.start..e.slice.end]) |c| x = (x << 8) | c;
        u.path_len = x;
        j = e.slice.end;
    }
    if (j != n) return error.Malformed;
}

/// KeyUsage ::= BIT STRING, bit 0 the high bit of its first byte. The bits past
/// the unused-bits count must be 0, as DER has them, or they would be read as
/// usages the certificate does not state.
fn keyUsage(v: []const u8) !u16 {
    const n = try whole(v);
    const e = try element(v, 0, n);
    const len = e.slice.end - e.slice.start;
    if (e.identifier.tag != .bitstring or e.slice.end != n or len < 1 or len > 3 or v[e.slice.start] > 7) return error.Malformed;
    const unused: u3 = @intCast(v[e.slice.start]);
    if (len == 1 and unused != 0) return error.Malformed;
    if (len > 1 and v[e.slice.end - 1] & ((@as(u8, 1) << unused) - 1) != 0) return error.Malformed;
    var bits: u16 = 0;
    for (v[e.slice.start + 1 .. e.slice.end], 0..) |c, k| {
        for (0..8) |j| if ((c >> @intCast(7 - j)) & 1 != 0) {
            bits |= @as(u16, 1) << @intCast(k * 8 + j);
        };
    }
    return bits;
}

/// ExtKeyUsageSyntax ::= SEQUENCE OF KeyPurposeId; whether it names client
/// authentication or any purpose.
fn extKeyUsage(v: []const u8) !bool {
    const n = try whole(v);
    const seq = try element(v, 0, n);
    if (seq.identifier.tag != .sequence or seq.slice.end != n or seq.slice.start == n) return error.Malformed;
    var client = false;
    var j = seq.slice.start;
    while (j < n) {
        const e = try element(v, j, n);
        j = e.slice.end;
        if (e.identifier.tag != .object_identifier) return error.Malformed;
        const id = v[e.slice.start..e.slice.end];
        if (std.mem.eql(u8, id, &client_auth_oid) or std.mem.eql(u8, id, &any_usage_oid)) client = true;
    }
    return client;
}

fn whole(v: []const u8) !u32 {
    if (v.len > std.math.maxInt(u32)) return error.Malformed;
    return @intCast(v.len);
}

/// The one DER element at `index` of `bytes`, as a Bundle stores its
/// certificates back to back; null when its length runs past the end.
pub fn span(bytes: []const u8, index: u32) ?[]const u8 {
    if (bytes.len > std.math.maxInt(u32)) return null;
    const e = element(bytes, index, @intCast(bytes.len)) catch return null;
    return bytes[index..e.slice.end];
}

/// A DER element at `i` whose header and contents both end by `limit`. The
/// length is decoded here, in `usize` and checked at each step: std's
/// `der.Element.parse` adds a 4-byte length to the offset in unchecked u32, which
/// a length near 2^32 overflows. DER's indefinite length (0x80) is refused.
fn element(bytes: []const u8, i: u32, limit: u32) !der.Element {
    if (limit > bytes.len or i >= limit or limit - i < 2) return error.CertificateFieldHasInvalidLength;
    const size = bytes[i + 1];
    var start: usize = @as(usize, i) + 2;
    var len: usize = size;
    if (size & 0x80 != 0) {
        const n = size & 0x7f;
        if (n == 0 or n > 4 or n > limit - start) return error.CertificateFieldHasInvalidLength;
        len = 0;
        for (bytes[start..][0..n]) |x| len = (len << 8) | x;
        start += n;
    }
    if (len > limit - start) return error.CertificateFieldHasInvalidLength;
    return .{ .identifier = @bitCast(bytes[i]), .slice = .{ .start = @intCast(start), .end = @intCast(start + len) } };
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
        if (parse(m)) |p| {
            _ = usage(p) catch {};
            _ = commonName(p);
        }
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
            _ = usage(mine) catch {};
            _ = commonName(mine);
        }
    }
}

test "x509.parse: a long-form length that wraps 32 bits is refused, not added" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const d = try pemFirst(a, "tests/tls/p256.crt");
    for (2..@min(d.len - 6, 200)) |at| {
        const m = try a.dupe(u8, d);
        m[at] = 0x30;
        m[at + 1] = 0x84;
        @memcpy(m[at + 2 ..][0..4], &[_]u8{ 0xff, 0xff, 0xff, 0xf0 });
        if (parse(m)) |p| _ = usage(p) catch {};
    }
}

test "x509.usage: what each fixture's extensions state" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const d = "tests/tls/clients/";
    const ca = try usage(parse(try pemFirst(a, d ++ "client-ca.crt")).?);
    try std.testing.expect(ca.ca and ca.path_len == null and ca.key_usage.? == key_cert_sign);
    const int0 = try usage(parse(try pemFirst(a, d ++ "int0.crt")).?);
    try std.testing.expect(int0.ca and int0.path_len.? == 0);
    const alice = try usage(parse(try pemFirst(a, d ++ "alice.crt")).?);
    try std.testing.expect(!alice.ca and alice.client_auth and alice.key_usage == null);
    const notca = try usage(parse(try pemFirst(a, d ++ "notca.crt")).?);
    try std.testing.expect(!notca.ca);
    try std.testing.expect(!(try usage(parse(try pemFirst(a, d ++ "ivan.crt")).?)).client_auth);
    try std.testing.expect(!(try usage(parse(try pemFirst(a, d ++ "judy.crt")).?)).allows(digital_signature));
    try std.testing.expect(!(try usage(parse(try pemFirst(a, d ++ "nosign.crt")).?)).allows(key_cert_sign));
    try std.testing.expectError(error.UnknownCritical, usage(parse(try pemFirst(a, d ++ "nina.crt")).?));
    try std.testing.expectError(error.NameConstraints, usage(parse(try pemFirst(a, d ++ "nc.crt")).?));
}

test "x509.parse: a key that leaves bytes inside its SubjectPublicKeyInfo is refused" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const d = try pemFirst(a, "tests/tls/clients/alice.crt");
    const key_end = parse(d).?.pub_key_slice.end;
    const p256_spki = [_]u8{ 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01 };
    const spki = std.mem.indexOf(u8, d, &p256_spki).?;
    var m: std.ArrayList(u8) = .empty;
    try m.appendSlice(a, d[0..key_end]);
    try m.appendSlice(a, &.{ 0x05, 0x00 });
    try m.appendSlice(a, d[key_end..]);
    m.items[spki + 1] += 2;
    for ([_]usize{ 0, 4 }) |at| {
        try std.testing.expectEqual(@as(u8, 0x82), m.items[at + 1]);
        std.mem.writeInt(u16, m.items[at + 2 ..][0..2], std.mem.readInt(u16, m.items[at + 2 ..][0..2], .big) + 2, .big);
    }
    try std.testing.expect(parse(m.items) == null);
}

test "x509.keyUsage: bits past the unused-bits count are refused, not read" {
    try std.testing.expectEqual(digital_signature | key_cert_sign, try keyUsage(&.{ 0x03, 0x02, 0x02, 0x84 }));
    try std.testing.expectError(error.Malformed, keyUsage(&.{ 0x03, 0x02, 0x07, 0x81 }));
    try std.testing.expectError(error.Malformed, keyUsage(&.{ 0x03, 0x01, 0x03 }));
}

fn fuzzCert(_: void, input: []const u8) anyerror!void {
    const p = parse(input) orelse return;
    _ = usage(p) catch {};
    _ = commonName(p);
    _ = (Certificate{ .buffer = input, .index = 0 }).parse() catch return;
}

test "fuzz: x509.parse, usage and commonName read any bytes in bounds" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    try std.testing.fuzz({}, fuzzCert, .{ .corpus = &.{
        try pemFirst(a, "tests/tls/p256.crt"),
        try pemFirst(a, "tests/tls/rsa.crt"),
        try pemFirst(a, "tests/tls/clients/nc.crt"),
        try pemFirst(a, "tests/tls/clients/int0.crt"),
    } });
}
