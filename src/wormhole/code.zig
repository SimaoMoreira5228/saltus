const std = @import("std");

const words = @import("words.zig");

pub const default_word_count = 2;

// SECURITY: long enough that nobody in the middle can grind a matching one while both sides wait.
const verifier_word_count = 6;

pub fn generate(
    io: std.Io,
    arena: std.mem.Allocator,
    number: []const u8,
    word_count: usize,
) ![]const u8 {
    var code: std.ArrayList(u8) = .empty;
    try code.appendSlice(arena, number);

    for (0..word_count) |i| {
        var byte: [1]u8 = undefined;
        io.random(&byte);
        const list = if (i % 2 == 0) &words.odd else &words.even;
        try code.append(arena, '-');
        try code.appendSlice(arena, list[byte[0]]);
    }

    return code.items;
}

pub fn verifierWords(writer: *std.Io.Writer, verifier: [32]u8) std.Io.Writer.Error!void {
    for (verifier[0..verifier_word_count], 0..) |byte, i| {
        const list = if (i % 2 == 0) &words.odd else &words.even;
        if (i != 0) {
            try writer.writeByte('-');
        }
        try writer.writeAll(list[byte]);
    }
}

pub fn nameplate(code: []const u8) error{InvalidCode}![]const u8 {
    const end = std.mem.indexOfScalar(u8, code, '-') orelse return error.InvalidCode;
    if (end == 0 or end + 1 == code.len) {
        return error.InvalidCode;
    }

    for (code[0..end]) |c| {
        if (!std.ascii.isDigit(c)) {
            return error.InvalidCode;
        }
    }

    return code[0..end];
}

test "nameplate needs digits and a password" {
    try std.testing.expectEqualStrings("7", try nameplate("7-guitarist-revenge"));
    try std.testing.expectError(error.InvalidCode, nameplate("tiger-anvil"));
    try std.testing.expectError(error.InvalidCode, nameplate("7-"));
    try std.testing.expectError(error.InvalidCode, nameplate("7"));
}
