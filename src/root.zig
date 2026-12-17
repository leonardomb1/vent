//! Root module: re-exports every subsystem so tests and the CLI can reach them.

pub const json = @import("base/json.zig");
pub const units = @import("base/units.zig");
pub const trace = @import("base/trace.zig");
pub const sys = @import("base/sys.zig");
pub const request = @import("http/request.zig");
pub const response = @import("http/response.zig");
pub const url = @import("http/url.zig");
pub const server = @import("http/server.zig");
pub const frame = @import("kernel/frame.zig");
pub const protocol = @import("kernel/protocol.zig");
pub const kernel = @import("kernel/kernel.zig");
pub const catalog = @import("serve/catalog.zig");
pub const params = @import("serve/params.zig");
pub const pool = @import("serve/pool.zig");
pub const cache = @import("serve/cache.zig");
pub const log = @import("serve/log.zig");
pub const handler = @import("serve/handler.zig");
pub const args = @import("cli/args.zig");
pub const cli = @import("cli/cli.zig");
pub const layers = @import("testing/layers.zig");
