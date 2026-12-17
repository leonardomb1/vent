//! Linux constants Zig 0.15.2's std leaves out.

/// `POLLRDHUP` (linux/poll.h): the peer closed its writing side. Polling a
/// client's socket for it alone tells a hang-up from a pipelined next request.
pub const POLLRDHUP: i16 = 0x2000;
