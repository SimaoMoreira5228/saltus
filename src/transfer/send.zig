const std = @import("std");

const bale = @import("bale");

const iroh = @import("../wormhole/iroh.zig");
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

    fn fromPath(io: Io, arena: std.mem.Allocator, path: []const u8) !Entry {
        const real_path = try Io.Dir.cwd().realPathFileAlloc(io, path, arena);
        const name = std.fs.path.basename(real_path);
        const stat = try Io.Dir.cwd().statFile(io, real_path, .{});

        if (name.len == 0 or (stat.kind != .file and stat.kind != .directory)) {
            return error.UnsupportedSource;
        }

        return .{
            .path = real_path,
            .name = try arena.dupeSentinel(u8, name, 0),
            .kind = if (stat.kind == .file) .file else .directory,
            .size = stat.size,
        };
    }
};

// NOTE: stock wormhole takes one item, so several travel as a folder of this name.
const bundle_name = "saltus-files";

// NOTE: the names travel in one mailbox message, which holds 256 KiB of hex.
const max_offered_names = 64 * 1024;

const stream_name = "stdin";

pub const Source = union(enum) {
    text: []const u8,
    entries: []const Entry,
    stdin,

    pub fn fromPaths(io: Io, arena: std.mem.Allocator, paths: []const []const u8) !Source {
        const entries = try arena.alloc(Entry, paths.len);
        var names: std.StringHashMapUnmanaged(void) = .empty;
        var named: usize = 0;

        for (entries, paths) |*entry, path| {
            entry.* = try .fromPath(io, arena, path);
            if ((try names.getOrPut(arena, entry.name)).found_existing) {
                return error.DuplicateName;
            }

            named += entry.name.len + 3;
            if (named > max_offered_names) {
                return error.TooManyPaths;
            }
        }

        return .{ .entries = entries };
    }
};

pub const Options = struct {
    relays: transit.Relays,
    iroh: *?*iroh.Endpoint,
    temporary_directory: []const u8,
};

pub fn run(
    io: Io,
    session: *Session,
    source: Source,
    options: Options,
    meter: *Meter,
) !void {
    const entries = switch (source) {
        .text => |text| return sendText(session, text),
        .entries => |entries| entries,
        .stdin => return sendStdin(io, session, options, meter),
    };
    const first = entries[0];

    const inputs = try session.arena.alloc(bale.bale_input, entries.len);
    for (inputs, entries) |*input, entry| {
        input.* = .{
            .path = entry.path.ptr,
            .name = entry.name.ptr,
        };
    }

    if (session.peer_takes_chunks) {
        const names = try session.arena.alloc([]const u8, entries.len);
        for (names, entries) |*name, entry| {
            name.* = entry.name;
        }

        const offer: sessions.Offer = .{ .bale = try chunks.list(inputs, names) };
        const channel: *Channel = try .offer(io, session, offer, options.relays, options.iroh);
        defer channel.close();
        return chunks.send(session.arena, channel, inputs, .fixed, meter);
    }

    if (entries.len == 1 and first.kind == .file) {
        const offer: sessions.Offer = .{
            .file = .{ .filename = first.name, .filesize = first.size },
        };
        const channel: *Channel = try .offer(io, session, offer, options.relays, options.iroh);
        defer channel.close();
        return stream(io, channel, first.path, first.size, meter);
    }

    // NOTE: a lone folder is zipped as its contents, which the receiver puts under `dirname`.
    if (entries.len == 1) {
        inputs[0].name = "";
    }

    const zip = try disk.packZip(
        io,
        session.arena,
        inputs,
        options.temporary_directory,
        meter,
    );
    defer Io.Dir.cwd().deleteFile(io, zip.zip_path) catch |err| {
        std.log.warn("could not remove {s}: {t}", .{ zip.zip_path, err });
    };

    const offer: sessions.Offer = .{
        .directory = .{
            .mode = "zipfile/deflated",
            .dirname = if (entries.len == 1) first.name else bundle_name,
            .zipsize = zip.zip_size,
            .numbytes = zip.bytes,
            .numfiles = zip.files,
        },
    };
    const channel: *Channel = try .offer(io, session, offer, options.relays, options.iroh);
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

    try confirm(channel, &hasher);
}

fn sendStdin(io: Io, session: *Session, options: Options, meter: *Meter) !void {
    var input = Io.File.stdin().readerStreaming(io, &.{});
    if (!session.peer_takes_stream) {
        return spool(io, session, &input.interface, options, meter);
    }

    const offer: sessions.Offer = .{ .stream = .{ .name = stream_name } };
    const channel: *Channel = try .offer(io, session, offer, options.relays, options.iroh);
    defer channel.close();

    meter.begin("sending", Meter.unknown, channel.route);
    errdefer meter.end();
    var hasher = Sha256.init(.{});
    var sent: u64 = 0;
    while (true) {
        const payload = channel.outgoing.payload();
        const length = try input.interface.readSliceShort(payload);

        // NOTE: an empty record ends the stream, so a lost connection cannot pass for the end.
        hasher.update(payload[0..length]);
        try channel.outgoing.send(length);
        if (length == 0) {
            break;
        }

        sent += length;
        meter.update(sent);
    }
    meter.end();

    try confirm(channel, &hasher);
}

// NOTE: stock wormhole needs the size up front, so the input is saved before it is offered.
fn spool(
    io: Io,
    session: *Session,
    input: *Io.Reader,
    options: Options,
    meter: *Meter,
) anyerror!void {
    const path = try disk.temporaryPath(io, session.arena, options.temporary_directory);
    const file = try Io.Dir.cwd().createFile(io, path, .{ .exclusive = true });
    defer Io.Dir.cwd().deleteFile(io, path) catch |err| {
        std.log.warn("could not remove {s}: {t}", .{ path, err });
    };

    const size = size: {
        defer file.close(io);
        var buffer: [64 * 1024]u8 = undefined;
        var writer = file.writerStreaming(io, &buffer);
        const size = try input.streamRemaining(&writer.interface);
        try writer.interface.flush();
        break :size size;
    };

    const entries: []const Entry = &.{.{
        .path = path,
        .name = stream_name,
        .kind = .file,
        .size = size,
    }};
    try run(io, session, .{ .entries = entries }, options, meter);
}

fn confirm(channel: *Channel, hasher: *Sha256) !void {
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
