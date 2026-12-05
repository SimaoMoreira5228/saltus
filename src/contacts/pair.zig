const std = @import("std");

const sessions = @import("../wormhole/session.zig");
const books = @import("book.zig");
const identities = @import("identity.zig");

// NOTE: both sides have established `session`, and the user has compared its verifier.
pub fn exchange(
    session: *sessions.Session,
    book: *books.Book,
    own: sessions.Pairing,
) ![]const u8 {
    try session.send(.{ .pair = own });

    const theirs = while (true) {
        const message = try session.receive();
        if (message.pair) |pairing| {
            break pairing;
        }
        if (message.offer != null) {
            return error.NotPairing;
        }
    };

    var key: [@sizeOf(identities.Id) / 2]u8 = undefined;
    if (theirs.id.len != @sizeOf(identities.Id) or theirs.name.len == 0) {
        return error.NotPairing;
    }
    _ = std.fmt.hexToBytes(&key, theirs.id) catch return error.NotPairing;

    return book.add(theirs.name, theirs.id);
}
