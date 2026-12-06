const std = @import("std");

const max_depth = 8;

pub const Value = union(enum) {
    integer: i64,
    string: []const u8,
    list: []const Value,
    dictionary: []const Entry,

    pub const Entry = struct {
        key: []const u8,
        value: Value,
    };

    pub fn get(value: Value, key: []const u8) ?Value {
        const entries = switch (value) {
            .dictionary => |entries| entries,
            else => return null,
        };

        for (entries) |entry| {
            if (std.mem.eql(u8, entry.key, key)) {
                return entry.value;
            }
        }

        return null;
    }

    pub fn bytes(value: Value) ?[]const u8 {
        return switch (value) {
            .string => |text| text,
            else => null,
        };
    }

    pub fn number(value: Value) ?i64 {
        return switch (value) {
            .integer => |integer| integer,
            else => null,
        };
    }
};

// NOTE: strings point into `text`, so it has to outlive the value.
pub fn parse(arena: std.mem.Allocator, text: []const u8) !Value {
    var position: usize = 0;
    const value = try parseValue(arena, text, &position, 0);
    if (position != text.len) {
        return error.InvalidBencode;
    }

    return value;
}

fn parseValue(arena: std.mem.Allocator, text: []const u8, position: *usize, depth: u8) !Value {
    if (depth > max_depth or position.* >= text.len) {
        return error.InvalidBencode;
    }

    switch (text[position.*]) {
        'i' => {
            position.* += 1;
            const end = std.mem.indexOfScalarPos(u8, text, position.*, 'e') orelse
                return error.InvalidBencode;
            const integer = std.fmt.parseInt(i64, text[position.*..end], 10) catch
                return error.InvalidBencode;
            position.* = end + 1;
            return .{ .integer = integer };
        },
        'l' => {
            position.* += 1;
            var items: std.ArrayList(Value) = .empty;
            while (position.* < text.len and text[position.*] != 'e') {
                try items.append(arena, try parseValue(arena, text, position, depth + 1));
            }
            try expectEnd(text, position);
            return .{ .list = items.items };
        },
        'd' => {
            position.* += 1;
            var entries: std.ArrayList(Value.Entry) = .empty;
            while (position.* < text.len and text[position.*] != 'e') {
                const key = try parseString(text, position);
                const value = try parseValue(arena, text, position, depth + 1);
                try entries.append(arena, .{ .key = key, .value = value });
            }
            try expectEnd(text, position);
            return .{ .dictionary = entries.items };
        },
        else => return .{ .string = try parseString(text, position) },
    }
}

fn expectEnd(text: []const u8, position: *usize) !void {
    if (position.* >= text.len) {
        return error.InvalidBencode;
    }

    position.* += 1;
}

fn parseString(text: []const u8, position: *usize) ![]const u8 {
    const colon = std.mem.indexOfScalarPos(u8, text, position.*, ':') orelse
        return error.InvalidBencode;
    const length = std.fmt.parseInt(usize, text[position.*..colon], 10) catch
        return error.InvalidBencode;
    const start = colon + 1;
    if (length > text.len - start) {
        return error.InvalidBencode;
    }

    position.* = start + length;
    return text[start..position.*];
}

test "a reply parses into what it holds and damage is refused" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    const reply = "d1:rd2:id3:abc3:seqi-7e5:nodesl1:x2:yzee1:y1:re";
    const value = try parse(arena.allocator(), reply);

    try std.testing.expectEqualStrings("r", value.get("y").?.bytes().?);
    try std.testing.expectEqualStrings("abc", value.get("r").?.get("id").?.bytes().?);
    try std.testing.expectEqual(@as(i64, -7), value.get("r").?.get("seq").?.number().?);
    try std.testing.expectEqual(@as(usize, 2), value.get("r").?.get("nodes").?.list.len);
    try std.testing.expectError(error.InvalidBencode, parse(arena.allocator(), "d1:ai1e"));
    try std.testing.expectError(error.InvalidBencode, parse(arena.allocator(), "5:abc"));
    try std.testing.expectError(error.InvalidBencode, parse(arena.allocator(), "i1ejunk"));
}
