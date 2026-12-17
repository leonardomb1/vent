//! An HTTP/1.1 request head, parsed strictly (RFC 9112). vent is an origin
//! server, not a proxy, so it refuses what a lenient parser would guess at and
//! two servers in a chain could read differently: a bare LF, a space before a
//! header's colon, a folded line, two Content-Length headers, any
//! Transfer-Encoding (no request vent takes needs chunking), a missing or doubled
//! Host, two Authorization headers (which one counts is a guess), and any target
//! that is not a path. Each refusal names the status the
//! connection answers before it closes.

const std = @import("std");

pub const max_head = 16 << 10;
pub const max_headers = 64;
pub const max_target = 4 << 10;

pub const Method = enum { GET, POST, HEAD, OPTIONS, PUT, PATCH, DELETE, other };

pub const Header = struct { name: []const u8, value: []const u8 };

pub const Head = struct {
    method: Method,
    method_text: []const u8,
    path: []const u8,
    query: []const u8,
    http10: bool,
    keep_alive: bool,
    content_length: u64 = 0,
    expect_continue: bool = false,
    /// Bytes of `buf` the head took, its blank line included.
    len: usize,
    headers: [max_headers]Header = undefined,
    n_headers: usize = 0,

    /// The value of the header `name` (case ignored), the first when it repeats.
    pub fn header(self: *const Head, name: []const u8) ?[]const u8 {
        for (self.headers[0..self.n_headers]) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, name)) return h.value;
        }
        return null;
    }
};

/// Why a head was refused, and the status that says so.
pub const Problem = struct {
    status: u16,
    msg: []const u8,
};

pub const Result = union(enum) {
    /// `buf` does not hold a whole head yet.
    partial,
    head: Head,
    bad: Problem,
};

/// Parses the request head at the start of `buf`.
pub fn parse(buf: []const u8) Result {
    const end = std.mem.indexOf(u8, buf, "\r\n\r\n") orelse {
        if (buf.len >= max_head) return bad(431, "the request head is larger than 16 KiB");
        if (hasBareLf(buf)) return bad(400, "a request line or header ends in a bare LF; HTTP needs CRLF");
        return .partial;
    };
    if (end + 4 > max_head) return bad(431, "the request head is larger than 16 KiB");
    const text = buf[0..end];
    if (std.mem.indexOfScalar(u8, text, 0) != null) return bad(400, "the request head holds a NUL byte");
    if (hasBareLf(text)) return bad(400, "a request line or header ends in a bare LF; HTTP needs CRLF");
    var lines = std.mem.splitSequence(u8, text, "\r\n");
    const line = lines.next() orelse return bad(400, "the request has no request line");
    var head = Head{ .method = .other, .method_text = "", .path = "", .query = "", .http10 = false, .keep_alive = true, .len = end + 4 };
    if (requestLine(line, &head)) |p| return .{ .bad = p };

    var hosts: usize = 0;
    var lengths: usize = 0;
    var auths: usize = 0;
    var conn_close = false;
    var conn_keep = false;
    while (lines.next()) |h| {
        if (h.len == 0) return bad(400, "an empty header line");
        if (h[0] == ' ' or h[0] == '\t') return bad(400, "a folded header line (obs-fold); send each header on one line");
        const colon = std.mem.indexOfScalar(u8, h, ':') orelse return bad(400, "a header line without a colon");
        const name = h[0..colon];
        if (name.len == 0 or !isToken(name)) return bad(400, "a header name that is not a token (no spaces before the colon)");
        const value = std.mem.trim(u8, h[colon + 1 ..], " \t");
        for (value) |c| if ((c < 0x20 and c != '\t') or c == 0x7f) return bad(400, "a header value holds a control character");
        if (head.n_headers == max_headers) return bad(431, "more than 64 headers");
        head.headers[head.n_headers] = .{ .name = name, .value = value };
        head.n_headers += 1;

        if (std.ascii.eqlIgnoreCase(name, "host")) {
            hosts += 1;
        } else if (std.ascii.eqlIgnoreCase(name, "authorization")) {
            auths += 1;
        } else if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            lengths += 1;
            if (value.len == 0 or value.len > 19) return bad(400, "a Content-Length that is not a number of bytes");
            for (value) |c| if (!std.ascii.isDigit(c)) return bad(400, "a Content-Length that is not a number of bytes");
            head.content_length = std.fmt.parseInt(u64, value, 10) catch return bad(400, "a Content-Length that is not a number of bytes");
        } else if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
            return bad(501, "Transfer-Encoding is not taken; send the body with a Content-Length");
        } else if (std.ascii.eqlIgnoreCase(name, "connection")) {
            var it = std.mem.tokenizeAny(u8, value, ", \t");
            while (it.next()) |tok| {
                if (std.ascii.eqlIgnoreCase(tok, "close")) conn_close = true;
                if (std.ascii.eqlIgnoreCase(tok, "keep-alive")) conn_keep = true;
            }
        } else if (std.ascii.eqlIgnoreCase(name, "expect")) {
            if (!std.ascii.eqlIgnoreCase(value, "100-continue")) return bad(417, "the only Expect taken is 100-continue");
            head.expect_continue = true;
        }
    }
    if (lengths > 1) return bad(400, "more than one Content-Length header");
    if (auths > 1) return bad(400, "more than one Authorization header; send one");
    if (!head.http10 and hosts != 1) return bad(400, if (hosts == 0) "an HTTP/1.1 request needs a Host header" else "more than one Host header");
    head.keep_alive = if (head.http10) conn_keep and !conn_close else !conn_close;
    return .{ .head = head };
}

fn bad(status: u16, msg: []const u8) Result {
    return .{ .bad = .{ .status = status, .msg = msg } };
}

fn requestLine(line: []const u8, head: *Head) ?Problem {
    const sp1 = std.mem.indexOfScalar(u8, line, ' ') orelse return .{ .status = 400, .msg = "a request line that is not `METHOD /path HTTP/1.1`" };
    const rest = line[sp1 + 1 ..];
    const sp2 = std.mem.indexOfScalar(u8, rest, ' ') orelse return .{ .status = 400, .msg = "a request line that is not `METHOD /path HTTP/1.1`" };
    const method = line[0..sp1];
    const target = rest[0..sp2];
    const version = rest[sp2 + 1 ..];
    if (method.len == 0 or !isToken(method)) return .{ .status = 400, .msg = "a method that is not a token" };
    if (target.len > max_target) return .{ .status = 414, .msg = "the request target is longer than 4 KiB" };
    if (target.len == 0 or target[0] != '/') return .{ .status = 400, .msg = "the request target must be a path starting with /" };
    for (target) |c| if (c <= 0x20 or c >= 0x7f) return .{ .status = 400, .msg = "the request target holds a space or a byte outside visible ASCII; percent-encode it" };
    if (std.mem.eql(u8, version, "HTTP/1.1")) {
        head.http10 = false;
    } else if (std.mem.eql(u8, version, "HTTP/1.0")) {
        head.http10 = true;
    } else if (std.mem.startsWith(u8, version, "HTTP/")) {
        return .{ .status = 505, .msg = "only HTTP/1.1 and HTTP/1.0 are served" };
    } else {
        return .{ .status = 400, .msg = "a request line that is not `METHOD /path HTTP/1.1`" };
    }
    head.method_text = method;
    head.method = std.meta.stringToEnum(Method, method) orelse .other;
    if (std.mem.indexOfScalar(u8, target, '?')) |q| {
        head.path = target[0..q];
        head.query = target[q + 1 ..];
    } else {
        head.path = target;
    }
    if (std.mem.indexOfScalar(u8, head.query, '#') != null or std.mem.indexOfScalar(u8, head.path, '#') != null)
        return .{ .status = 400, .msg = "a request target holds a fragment (#)" };
    return null;
}

fn hasBareLf(text: []const u8) bool {
    for (text, 0..) |c, i| {
        if (c == '\n' and (i == 0 or text[i - 1] != '\r')) return true;
        if (c == '\r' and i + 1 < text.len and text[i + 1] != '\n') return true;
    }
    return false;
}

fn isToken(s: []const u8) bool {
    for (s) |c| {
        const ok = std.ascii.isAlphanumeric(c) or switch (c) {
            '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => true,
            else => false,
        };
        if (!ok) return false;
    }
    return true;
}

fn expectBad(status: u16, raw: []const u8) !void {
    switch (parse(raw)) {
        .bad => |p| try std.testing.expectEqual(status, p.status),
        else => return error.TestExpectedBad,
    }
}

fn expectHead(raw: []const u8) !Head {
    return switch (parse(raw)) {
        .head => |h| h,
        .partial => error.TestUnexpectedPartial,
        .bad => |p| {
            std.debug.print("refused: {d} {s}\n", .{ p.status, p.msg });
            return error.TestUnexpectedBad;
        },
    };
}

test "request.parse: a GET with a query, keep-alive by default" {
    const raw = "GET /v1/q/finance/revenue?desde=1995-01-01&ate=x HTTP/1.1\r\nHost: localhost\r\nUser-Agent: t\r\n\r\nNEXT";
    const h = try expectHead(raw);
    try std.testing.expectEqual(Method.GET, h.method);
    try std.testing.expectEqualStrings("/v1/q/finance/revenue", h.path);
    try std.testing.expectEqualStrings("desde=1995-01-01&ate=x", h.query);
    try std.testing.expect(h.keep_alive);
    try std.testing.expectEqual(raw.len - "NEXT".len, h.len);
    try std.testing.expectEqualStrings("t", h.header("user-agent").?);
}

test "request.parse: POST with a length, Connection close, HTTP/1.0 default close" {
    const h = try expectHead("POST /v1/q/a HTTP/1.1\r\nHost: x\r\nContent-Length: 12\r\nConnection: close\r\n\r\n");
    try std.testing.expectEqual(@as(u64, 12), h.content_length);
    try std.testing.expect(!h.keep_alive);
    const h10 = try expectHead("GET / HTTP/1.0\r\n\r\n");
    try std.testing.expect(!h10.keep_alive);
    const h10k = try expectHead("GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n");
    try std.testing.expect(h10k.keep_alive);
}

test "request.parse: an incomplete head waits for more bytes" {
    try std.testing.expect(parse("GET / HTTP/1.1\r\nHost: x\r\n") == .partial);
    try std.testing.expect(parse("") == .partial);
}

test "request.parse: the smuggling shapes are refused" {
    try expectBad(501, "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n");
    try expectBad(501, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n");
    try expectBad(400, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\n");
    try expectBad(400, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: +3\r\n\r\n");
    try expectBad(400, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length : 3\r\n\r\n");
    try expectBad(400, "GET / HTTP/1.1\r\nHost: x\r\nX-A: 1\r\n folded\r\n\r\n");
    try expectBad(400, "GET / HTTP/1.1\nHost: x\r\n\r\n");
    try expectBad(400, "GET / HTTP/1.1\r\nHost: x\r\nX: a\rb\r\n\r\n");
}

test "request.parse: Host is required once on HTTP/1.1" {
    try expectBad(400, "GET / HTTP/1.1\r\n\r\n");
    try expectBad(400, "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n");
}

test "request.parse: Authorization is taken once" {
    try expectBad(400, "GET / HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer a\r\nauthorization: Bearer b\r\n\r\n");
    const h = try expectHead("GET / HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer a\r\n\r\n");
    try std.testing.expectEqualStrings("Bearer a", h.header("authorization").?);
}

test "request.parse: targets, versions, limits" {
    try expectBad(400, "GET http://evil/ HTTP/1.1\r\nHost: x\r\n\r\n");
    try expectBad(400, "GET * HTTP/1.1\r\nHost: x\r\n\r\n");
    try expectBad(400, "GET /a#frag HTTP/1.1\r\nHost: x\r\n\r\n");
    try expectBad(505, "GET / HTTP/2.0\r\nHost: x\r\n\r\n");
    try expectBad(400, "GET / FTP/1.0\r\nHost: x\r\n\r\n");
    try expectBad(400, "GET  / HTTP/1.1\r\nHost: x\r\n\r\n");
    try expectBad(417, "POST / HTTP/1.1\r\nHost: x\r\nExpect: magic\r\n\r\n");
    try expectBad(400, "GET / HTTP/1.1\r\nHost: x\r\nX: \x01\r\n\r\n");

    var big: [max_head + 10]u8 = undefined;
    @memset(&big, 'a');
    @memcpy(big[0..16], "GET / HTTP/1.1\r\n");
    try expectBad(431, &big);

    var many: std.ArrayList(u8) = .empty;
    defer many.deinit(std.testing.allocator);
    try many.appendSlice(std.testing.allocator, "GET / HTTP/1.1\r\nHost: x\r\n");
    for (0..max_headers) |_| try many.appendSlice(std.testing.allocator, "X-A: 1\r\n");
    try many.appendSlice(std.testing.allocator, "\r\n");
    try expectBad(431, many.items);
}

test "request.parse: Expect 100-continue is noted" {
    const h = try expectHead("POST /v1/q/a HTTP/1.1\r\nHost: x\r\nContent-Length: 2000\r\nExpect: 100-continue\r\n\r\n");
    try std.testing.expect(h.expect_continue);
}

fn fuzzParse(_: void, input: []const u8) anyerror!void {
    switch (parse(input)) {
        .head => |h| {
            try std.testing.expect(h.len <= input.len and h.len >= 4);
            try std.testing.expect(std.mem.endsWith(u8, input[0..h.len], "\r\n\r\n"));
            try std.testing.expect(h.path.len > 0 and h.path[0] == '/');
            try std.testing.expect(h.n_headers <= max_headers);
            try std.testing.expect(h.method_text.len > 0);
            for (h.headers[0..h.n_headers]) |hd| try std.testing.expect(hd.name.len > 0);
            _ = h.header("host");
        },
        .bad => |b| try std.testing.expect(b.status >= 400 and b.status < 600),
        .partial => try std.testing.expect(std.mem.indexOf(u8, input, "\r\n\r\n") == null),
    }
}

test "fuzz: request.parse ends in a head, a refusal, or wants more, and a head lies in its input" {
    try std.testing.fuzz({}, fuzzParse, .{ .corpus = &.{
        "GET / HTTP/1.1\r\nHost: a\r\n\r\n",
        "POST /v1/q/x HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\nContent-Type: application/json\r\n\r\n{}",
        "GET /v1/q/finance/revenue?desde=1995-01-01 HTTP/1.0\r\nHost: a\r\nConnection: keep-alive\r\nExpect: 100-continue\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n",
        "GET / HTTP/1.1\nHost: a\n\n",
    } });
}
