//! Response heads. Every response carries what a JSON data API should send: its
//! length, `Cache-Control: no-store` (results are data no shared cache may
//! keep), `X-Content-Type-Options: nosniff`, and a Date (RFC 9110 §6.6.1).

const std = @import("std");

pub const Extra = struct { name: []const u8, value: []const u8 };

pub fn reason(status: u16) []const u8 {
    return switch (status) {
        100 => "Continue",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        412 => "Precondition Failed",
        413 => "Content Too Large",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        416 => "Range Not Satisfiable",
        417 => "Expectation Failed",
        421 => "Misdirected Request",
        422 => "Unprocessable Content",
        423 => "Locked",
        424 => "Failed Dependency",
        425 => "Too Early",
        426 => "Upgrade Required",
        428 => "Precondition Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        451 => "Unavailable For Legal Reasons",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        else => "Unknown",
    };
}

/// Writes the head of a response whose body is `body_len` bytes of `content_type`.
pub fn head(w: *std.Io.Writer, status: u16, content_type: []const u8, body_len: usize, keep_alive: bool, extra: []const Extra, now_s: i64) std.Io.Writer.Error!void {
    try w.print("HTTP/1.1 {d} {s}\r\n", .{ status, reason(status) });
    try w.writeAll("Date: ");
    try imfDate(w, now_s);
    if (status == 204) {
        try w.writeAll("\r\n");
    } else try w.print("\r\nContent-Type: {s}\r\nContent-Length: {d}\r\n", .{ content_type, body_len });
    try w.writeAll("Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n");
    if (!keep_alive) try w.writeAll("Connection: close\r\n");
    for (extra) |e| try w.print("{s}: {s}\r\n", .{ e.name, e.value });
    try w.writeAll("\r\n");
}

/// `secs` since the Unix epoch as an IMF-fixdate: `Sun, 06 Nov 1994 08:49:37 GMT`.
pub fn imfDate(w: *std.Io.Writer, secs: i64) std.Io.Writer.Error!void {
    const days = [_][]const u8{ "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
    const months = [_][]const u8{ "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
    const es = std.time.epoch.EpochSeconds{ .secs = @intCast(@max(secs, 0)) };
    const day = es.getEpochDay();
    const yd = day.calculateYearDay();
    const md = yd.calculateMonthDay();
    const ds = es.getDaySeconds();
    try w.print("{s}, {d:0>2} {s} {d} {d:0>2}:{d:0>2}:{d:0>2} GMT", .{
        days[@intCast((day.day + 4) % 7)],
        md.day_index + 1,
        months[@intFromEnum(md.month) - 1],
        yd.year,
        ds.getHoursIntoDay(),
        ds.getMinutesIntoHour(),
        ds.getSecondsIntoMinute(),
    });
}

test "response.imfDate: the RFC 9110 example" {
    var buf: [64]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try imfDate(&w, 784111777);
    try std.testing.expectEqualStrings("Sun, 06 Nov 1994 08:49:37 GMT", w.buffered());
}

test "response.head: status line, length, safety headers, close" {
    var buf: [512]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try head(&w, 404, "application/json", 12, false, &.{.{ .name = "X-Trace-Id", .value = "abc" }}, 0);
    const out = w.buffered();
    try std.testing.expect(std.mem.startsWith(u8, out, "HTTP/1.1 404 Not Found\r\nDate: Thu, 01 Jan 1970 00:00:00 GMT\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, out, "Content-Length: 12\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "Cache-Control: no-store\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "Connection: close\r\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, out, "X-Trace-Id: abc\r\n\r\n"));
}

test "response.head: a 204 carries no Content-Type or Content-Length" {
    var buf: [512]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try head(&w, 204, "application/json", 0, true, &.{}, 0);
    const out = w.buffered();
    try std.testing.expect(std.mem.startsWith(u8, out, "HTTP/1.1 204 No Content\r\nDate: Thu, 01 Jan 1970 00:00:00 GMT\r\nCache-Control: no-store\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, out, "\r\nContent-Length:") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "\r\nContent-Type:") == null);
}
