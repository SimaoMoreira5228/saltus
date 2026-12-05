const std = @import("std");

const sessions = @import("../wormhole/session.zig");
const transit = @import("../wormhole/transit.zig");
const Channel = @import("channel.zig").Channel;
const chunks = @import("chunks.zig");
const disk = @import("disk.zig");
const Meter = @import("meter.zig").Meter;

const Io = std.Io;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Session = sessions.Session;

pub const Entry = struct {
    path: [:0]const u8,
    name: [:0]const u8,
    kind: enum { file, directory },
    size: u64,
};

pub const Source = union(enum) {
    text: []const u8,
    entry: Entry,

    pub fn fromPath(io: Io, arena: std.mem.Allocator, path: []const u8) !Source {
        const real_path = try Io.Dir.cwd().realPathFileAlloc(io, path, arena);
        const name = std.fs.path.basename(real_path);
        const stat = try Io.Dir.cwd().statFile(io, real_path, .{});

        if (name.len == 0 or (stat.kind != .file and stat.kind != .directory)) {
            return error.UnsupportedSource;
        }

        return .{ .entry = .{
            .path = real_path,
            .name = try arena.dupeSentinel(u8, name, 0),
            .kind = if (stat.kind == .file) .file else .directory,
            .size = stat.size,
        } };
    }
};

pub const Options = struct {
    relay: ?transit.Endpoint,
    temporary_directory: []const u8,
};

pub fn run(
    io: Io,
    session: *Session,
    source: Source,
    options: Options,
    meter: *Meter,
) !void {
    const entry = switch (source) {
        .text => |text| return sendText(session, text),
        .entry => |entry| entry,
    };

    if (session.peer_takes_chunks) {
        const offer: sessions.Offer = .{ .bale = try chunks.list(entry.path, entry.name) };
        const channel: *Channel = try .offer(io, session, offer, options.relay);
        defer channel.close();
        return chunks.send(session.arena, channel, entry.path, entry.name, meter);
    }

    if (entry.kind == .file) {
        const offer: sessions.Offer = .{
            .file = .{ .filename = entry.name, .filesize = entry.size },
        };
        const channel: *Channel = try .offer(io, session, offer, options.relay);
        defer channel.close();
        return stream(io, channel, entry.path, entry.size, meter);
    }

    const zip = try disk.packDirectory(
        io,
        session.arena,
        entry.path,
        options.temporary_directory,
        meter,
    );
    defer Io.Dir.cwd().deleteFile(io, zip.zip_path) catch |err| {
        std.log.warn("could not remove {s}: {t}", .{ zip.zip_path, err });
    };

    const offer: sessions.Offer = .{
        .directory = .{
            .mode = "zipfile/deflated",
            .dirname = entry.name,
            .zipsize = zip.zip_size,
            .numbytes = zip.bytes,
            .numfiles = zip.files,
        },
    };
    const channel: *Channel = try .offer(io, session, offer, options.relay);
    defer channel.close();
    try stream(io, channel, zip.zip_path, zip.zip_size, meter);
}

fn sendText(session: *Session, text: []const u8) !void {
    try session.send(.{ .offer = sessions.Offer{ .message = text } });

    while (true) {
        const message = try session.receive();
        const answer = message.answer orelse continue;
        return expectOk(answer.message_ack);
    }
}

fn stream(
    io: Io,
    channel: *Channel,
    path: []const u8,
    size: u64,
    meter: *Meter,
) !void {
    const file = try Io.Dir.cwd().openFile(io, path, .{});
    defer file.close(io);
    var file_reader = file.reader(io, &.{});

    meter.begin("sending", size, channel.route);
    errdefer meter.end();
    var hasher = Sha256.init(.{});
    var sent: u64 = 0;
    while (sent < size) {
        const payload = channel.outgoing.payload();
        const wanted: usize = @intCast(@min(size - sent, payload.len));
        try file_reader.interface.readSliceAll(payload[0..wanted]);

        hasher.update(payload[0..wanted]);
        try channel.outgoing.send(wanted);
        sent += wanted;
        meter.update(sent);
    }
    meter.end();

    const Ack = struct {
        ack: []const u8,
        sha256: ?[]const u8 = null,
    };
    var scratch: [1024]u8 = undefined;
    var fixed: std.heap.FixedBufferAllocator = .init(&scratch);
    const ack = try std.json.parseFromSliceLeaky(
        Ack,
        fixed.allocator(),
        try channel.incoming.next(),
        .{ .ignore_unknown_fields = true },
    );
    try expectOk(ack.ack);

    if (ack.sha256) |received| {
        const digest = std.fmt.bytesToHex(hasher.finalResult(), .lower);
        if (!std.ascii.eqlIgnoreCase(received, &digest)) {
            return error.ChecksumMismatch;
        }
    }
}

fn expectOk(answer: ?[]const u8) !void {
    if (!std.mem.eql(u8, answer orelse "", "ok")) {
        return error.Rejected;
    }
}
