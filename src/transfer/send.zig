const std = @import("std");

const keys = @import("../wormhole/keys.zig");
const records = @import("../wormhole/records.zig");
const sessions = @import("../wormhole/session.zig");
const transit = @import("../wormhole/transit.zig");
const disk = @import("disk.zig");

const Io = std.Io;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Session = sessions.Session;

pub const Source = union(enum) {
    text: []const u8,
    path: []const u8,
};

const Body = struct {
    path: []const u8,
    size: u64,
    temporary: bool,
};

pub const Prepared = struct {
    offer: sessions.Offer,
    body: ?Body,

    pub fn init(
        io: Io,
        arena: std.mem.Allocator,
        source: Source,
        temporary_directory: []const u8,
    ) !Prepared {
        const path = switch (source) {
            .text => |text| return .{
                .offer = .{ .message = text },
                .body = null,
            },
            .path => |path| path,
        };

        const real_path = try Io.Dir.cwd().realPathFileAlloc(io, path, arena);
        const name = std.fs.path.basename(real_path);
        const stat = try Io.Dir.cwd().statFile(io, real_path, .{});

        if (name.len == 0 or (stat.kind != .file and stat.kind != .directory)) {
            return error.UnsupportedSource;
        }

        if (stat.kind == .file) {
            return .{
                .offer = .{ .file = .{ .filename = name, .filesize = stat.size } },
                .body = .{ .path = real_path, .size = stat.size, .temporary = false },
            };
        }

        const packed_directory = try disk.packDirectory(io, arena, real_path, temporary_directory);
        return .{
            .offer = .{ .directory = .{
                .mode = "zipfile/deflated",
                .dirname = name,
                .zipsize = packed_directory.zip_size,
                .numbytes = packed_directory.bytes,
                .numfiles = packed_directory.files,
            } },
            .body = .{
                .path = packed_directory.zip_path,
                .size = packed_directory.zip_size,
                .temporary = true,
            },
        };
    }

    pub fn deinit(prepared: *const Prepared, io: Io) void {
        const body = prepared.body orelse return;
        if (body.temporary) {
            Io.Dir.cwd().deleteFile(io, body.path) catch |err| {
                std.log.warn("could not remove {s}: {t}", .{ body.path, err });
            };
        }
    }
};

pub fn run(
    io: Io,
    session: *Session,
    prepared: *const Prepared,
    relay: ?transit.Endpoint,
    progress: std.Progress.Node,
) !void {
    const body = prepared.body orelse {
        try session.send(.{ .offer = prepared.offer });
        while (true) {
            const message = try session.receive();
            const answer = message.answer orelse continue;
            try expectOk(answer.message_ack);
            return;
        }
    };

    var route: transit.Transit = try .open(
        io,
        session.arena,
        .sender,
        session.transitKey(),
        relay,
    );
    defer route.close(io);

    try session.send(.{ .transit = route.info });
    try session.send(.{ .offer = prepared.offer });

    var peer: ?transit.Info = null;
    var accepted = false;
    while (peer == null or !accepted) {
        const message = try session.receive();
        if (message.transit) |info| {
            peer = info;
        }
        if (message.answer) |answer| {
            try expectOk(answer.file_ack);
            accepted = true;
        }
    }

    const link = try route.connect(io, peer.?);
    defer link.stream.close(io);
    std.log.info("sending over {t} connection", .{link.route});

    try stream(io, session, link.stream, body, progress);
}

fn stream(
    io: Io,
    session: *Session,
    connection: Io.net.Stream,
    body: Body,
    progress: std.Progress.Node,
) !void {
    const key = session.transitKey();
    var writer = connection.writer(io, &.{});
    var reader = connection.reader(io, try session.arena.alloc(u8, 4096));
    var outgoing: records.RecordWriter = try .init(
        session.arena,
        &writer.interface,
        keys.derive(key, "transit_record_sender_key"),
    );
    var incoming: records.RecordReader = try .init(
        session.arena,
        &reader.interface,
        keys.derive(key, "transit_record_receiver_key"),
    );

    const file = try Io.Dir.cwd().openFile(io, body.path, .{});
    defer file.close(io);
    var file_reader = file.reader(io, &.{});

    const node = progress.start("KiB sent", @intCast(body.size / 1024));
    defer node.end();

    var hasher = Sha256.init(.{});
    var sent: u64 = 0;
    while (sent < body.size) {
        const wanted: usize = @intCast(@min(body.size - sent, records.sent_payload));
        const chunk = outgoing.payload()[0..wanted];
        try file_reader.interface.readSliceAll(chunk);

        hasher.update(chunk);
        try outgoing.send(wanted);
        sent += wanted;
        node.setCompletedItems(@intCast(sent / 1024));
    }

    const Ack = struct {
        ack: []const u8,
        sha256: ?[]const u8 = null,
    };
    const ack = try std.json.parseFromSliceLeaky(Ack, session.arena, try incoming.next(), .{
        .ignore_unknown_fields = true,
    });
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
        return error.PeerRefused;
    }
}
