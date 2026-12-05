const std = @import("std");

const keys = @import("keys.zig");

const Io = std.Io;

pub const sent_payload = 128 * 1024;
pub const max_received_record = 4 * 1024 * 1024;

const length_size = @sizeOf(u32);
const header_size = length_size + keys.nonce_length + keys.tag_length;

pub const RecordWriter = struct {
    writer: *Io.Writer,
    key: keys.Key,
    sequence: u64,
    buffer: *[header_size + sent_payload]u8,

    pub fn init(arena: std.mem.Allocator, writer: *Io.Writer, key: keys.Key) !RecordWriter {
        return .{
            .writer = writer,
            .key = key,
            .sequence = 0,
            .buffer = try arena.create([header_size + sent_payload]u8),
        };
    }

    // NOTE: records are sealed in place, so the caller fills this and then calls `send`.
    pub fn payload(records: *RecordWriter) *[sent_payload]u8 {
        return records.buffer[header_size..];
    }

    pub fn send(records: *RecordWriter, length: usize) !void {
        const sealed = records.buffer[length_size..][0..keys.sealedLength(length)];
        std.mem.writeInt(u32, records.buffer[0..length_size], @intCast(sealed.len), .big);
        keys.seal(sealed, records.payload()[0..length], nonceFor(records.sequence), records.key);
        records.sequence += 1;

        try records.writer.writeAll(records.buffer[0 .. length_size + sealed.len]);
        try records.writer.flush();
    }
};

pub const RecordReader = struct {
    reader: *Io.Reader,
    key: keys.Key,
    sequence: u64,
    buffer: []u8,

    pub fn init(arena: std.mem.Allocator, reader: *Io.Reader, key: keys.Key) !RecordReader {
        return .{
            .reader = reader,
            .key = key,
            .sequence = 0,
            .buffer = try arena.alloc(u8, max_received_record),
        };
    }

    // NOTE: the returned bytes are overwritten by the next call.
    pub fn next(records: *RecordReader) ![]const u8 {
        var prefix: [length_size]u8 = undefined;
        try records.reader.readSliceAll(&prefix);

        const length = std.mem.readInt(u32, &prefix, .big);
        if (length < keys.sealedLength(0) or length > records.buffer.len) {
            return error.InvalidRecord;
        }

        const sealed = records.buffer[0..length];
        try records.reader.readSliceAll(sealed);

        const nonce = nonceFor(records.sequence);
        if (!std.mem.eql(u8, sealed[0..keys.nonce_length], &nonce)) {
            return error.InvalidRecord;
        }
        records.sequence += 1;

        return keys.open(sealed, records.key);
    }
};

fn nonceFor(sequence: u64) keys.Nonce {
    var nonce: keys.Nonce = @splat(0);
    std.mem.writeInt(u64, nonce[keys.nonce_length - @sizeOf(u64) ..], sequence, .big);
    return nonce;
}

test "records round trip and refuse tampering and replays" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    var wire: [1024]u8 = undefined;
    var output: Io.Writer = .fixed(&wire);
    const key: keys.Key = @splat(7);

    var sender: RecordWriter = try .init(arena.allocator(), &output, key);
    @memcpy(sender.payload()[0..5], "hello");
    try sender.send(5);
    const first = output.end;

    var input: Io.Reader = .fixed(output.buffered());
    var receiver: RecordReader = try .init(arena.allocator(), &input, key);
    try std.testing.expectEqualStrings("hello", try receiver.next());

    var replay: Io.Reader = .fixed(wire[0..first]);
    receiver.reader = &replay;
    try std.testing.expectError(error.InvalidRecord, receiver.next());

    wire[first - 1] ^= 1;
    var tampered: Io.Reader = .fixed(wire[0..first]);
    receiver.reader = &tampered;
    receiver.sequence = 0;
    try std.testing.expectError(error.DecryptionFailed, receiver.next());
}
