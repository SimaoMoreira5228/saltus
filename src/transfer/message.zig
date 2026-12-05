const std = @import("std");

const records = @import("../wormhole/records.zig");

const header_size = 1 + @sizeOf(u64);

pub const Kind = enum(u8) {
    manifest = 1,
    want = 2,
    chunk = 3,
    committed = 4,
    offer = 5,
    answer = 6,
    _,
};

pub fn send(outgoing: *records.RecordWriter, kind: Kind, parts: []const []const u8) !void {
    var length: u64 = 0;
    for (parts) |part| {
        length += part.len;
    }

    const payload = outgoing.payload();
    payload[0] = @backingInt(kind);
    std.mem.writeInt(u64, payload[1..header_size], length, .little);
    var filled: usize = header_size;

    for (parts) |part| {
        var rest = part;
        while (rest.len != 0) {
            if (filled == payload.len) {
                try outgoing.send(filled);
                filled = 0;
            }

            const count = @min(rest.len, payload.len - filled);
            @memcpy(payload[filled..][0..count], rest[0..count]);
            filled += count;
            rest = rest[count..];
        }
    }

    try outgoing.send(filled);
}

pub const Message = struct {
    kind: Kind,
    length: u64,
    first: []const u8,

    pub fn receive(incoming: *records.RecordReader) !Message {
        const record = try incoming.next();
        if (record.len < header_size) {
            return error.InvalidMessage;
        }

        const message: Message = .{
            .kind = @fromBackingInt(@intCast(record[0])),
            .length = std.mem.readInt(u64, record[1..header_size], .little),
            .first = record[header_size..],
        };
        if (message.first.len > message.length) {
            return error.InvalidMessage;
        }

        return message;
    }

    // NOTE: must be called before anything else is read from `incoming`.
    pub fn read(message: Message, incoming: *records.RecordReader, buffer: []u8) ![]u8 {
        if (message.length > buffer.len) {
            return error.MessageTooLarge;
        }

        const body = buffer[0..@intCast(message.length)];
        @memcpy(body[0..message.first.len], message.first);
        var filled = message.first.len;
        while (filled < body.len) {
            const record = try incoming.next();
            if (record.len == 0 or record.len > body.len - filled) {
                return error.InvalidMessage;
            }

            @memcpy(body[filled..][0..record.len], record);
            filled += record.len;
        }

        return body;
    }
};

test "messages span records and respect the reader's limit" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const large = try allocator.alloc(u8, records.sent_payload * 2 + 5);
    for (large, 0..) |*byte, i| {
        byte.* = @truncate(i);
    }

    var wire: std.Io.Writer.Allocating = .init(allocator);
    var outgoing: records.RecordWriter = try .init(allocator, &wire.writer, @splat(3));
    try send(&outgoing, .chunk, &.{ "head", large });

    const buffer = try allocator.alloc(u8, large.len + 4);
    var input: std.Io.Reader = .fixed(wire.written());
    var incoming: records.RecordReader = try .init(allocator, &input, @splat(3));
    const message: Message = try .receive(&incoming);
    try std.testing.expectEqual(.chunk, message.kind);
    try std.testing.expectError(error.MessageTooLarge, message.read(&incoming, buffer[0..8]));

    const body = try message.read(&incoming, buffer);
    try std.testing.expectEqualStrings("head", body[0..4]);
    try std.testing.expectEqualSlices(u8, large, body[4..]);
}
