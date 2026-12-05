const std = @import("std");

const sessions = @import("../wormhole/session.zig");
const transit = @import("../wormhole/transit.zig");
const Channel = @import("channel.zig").Channel;
const disk = @import("disk.zig");

const Io = std.Io;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Session = sessions.Session;

pub const Kind = enum { text, file, directory, chunks };

pub const Incoming = struct {
    kind: Kind,
    offer: sessions.Offer,
    peer: ?transit.Info,

    pub fn wait(session: *Session) !Incoming {
        var offer: ?sessions.Offer = null;
        var peer: ?transit.Info = null;

        while (true) {
            const message = try session.receive();
            if (message.transit) |info| {
                peer = info;
            }
            if (message.offer) |received| {
                offer = received;
            }

            const known = offer orelse continue;
            if (known.message != null) {
                return .{ .kind = .text, .offer = known, .peer = peer };
            }
            if (peer == null) {
                continue;
            }
            if (known.bale != null) {
                return .{ .kind = .chunks, .offer = known, .peer = peer };
            }
            if (known.file != null) {
                return .{ .kind = .file, .offer = known, .peer = peer };
            }
            if (known.directory != null) {
                return .{ .kind = .directory, .offer = known, .peer = peer };
            }
            return error.UnsupportedOffer;
        }
    }

    pub fn acknowledgeText(incoming: *const Incoming, session: *Session) !void {
        std.debug.assert(incoming.kind == .text);
        try session.send(.{ .answer = sessions.Answer{ .message_ack = "ok" } });
    }

    pub fn reject(session: *Session) !void {
        try session.send(.{ .@"error" = "transfer rejected" });
    }

    pub fn accept(
        incoming: *const Incoming,
        io: Io,
        session: *Session,
        directory: []const u8,
        replace: bool,
        relay: ?transit.Endpoint,
        progress: std.Progress.Node,
    ) !void {
        const arena = session.arena;
        const root = try arena.dupeSentinel(u8, directory, 0);
        const name = try entryName(arena, switch (incoming.kind) {
            .file => incoming.offer.file.?.filename,
            .directory => incoming.offer.directory.?.dirname,
            .text, .chunks => unreachable,
        });

        try Io.Dir.cwd().createDirPath(io, directory);
        var destination: disk.Destination = try .open(root, replace);
        defer destination.close();

        const channel: *Channel = try .accept(io, session, incoming.peer.?, relay);
        defer channel.close();
        var body: Body = .{ .channel = channel, .hasher = .init(.{}) };

        if (incoming.kind == .file) {
            try destination.beginFile(name);
            try body.copy(incoming.offer.file.?.filesize, &destination, progress);
            try destination.commit();
            return body.acknowledge();
        }

        const offer = incoming.offer.directory.?;
        const zip_path = try disk.temporaryZipPath(io, arena, directory);
        const zip = try Io.Dir.cwd().createFile(io, zip_path, .{ .exclusive = true });
        defer Io.Dir.cwd().deleteFile(io, zip_path) catch |err| {
            std.log.warn("could not remove {s}: {t}", .{ zip_path, err });
        };
        {
            defer zip.close(io);
            var writer = zip.writerStreaming(io, &.{});
            try body.copy(offer.zipsize, &writer.interface, progress);
        }

        try destination.createDirectory(name);
        const target = try std.fs.path.join(arena, &.{ directory, name });
        const target_z = try arena.dupeSentinel(u8, target, 0);
        try disk.extractZip(zip_path, target_z, offer.numbytes, replace);
        try body.acknowledge();
    }
};

const Body = struct {
    channel: *Channel,
    hasher: Sha256,

    // SECURITY: the peer never gets to write more than the size the user agreed to.
    fn copy(body: *Body, size: u64, sink: anytype, progress: std.Progress.Node) !void {
        const node = progress.start("KiB received", @intCast(size / 1024));
        defer node.end();

        var received: u64 = 0;
        while (received < size) {
            const data = try body.channel.incoming.next();
            if (data.len > size - received) {
                return error.TooMuchData;
            }

            body.hasher.update(data);
            try sink.writeAll(data);
            received += data.len;
            node.setCompletedItems(@intCast(received / 1024));
        }
    }

    fn acknowledge(body: *Body) !void {
        const digest = std.fmt.bytesToHex(body.hasher.finalResult(), .lower);
        const outgoing = &body.channel.outgoing;
        const ack = std.fmt.bufPrint(
            outgoing.payload(),
            "{{\"ack\":\"ok\",\"sha256\":\"{s}\"}}",
            .{&digest},
        ) catch unreachable;
        try outgoing.send(ack.len);
    }
};

// SECURITY: an offered name is a single path component; bale then applies the rest of its rules.
fn entryName(arena: std.mem.Allocator, name: []const u8) ![:0]const u8 {
    const reserved = std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..");
    if (name.len == 0 or reserved or std.mem.indexOfAny(u8, name, "/\\\x00") != null) {
        return error.UnsafeName;
    }

    return arena.dupeSentinel(u8, name, 0);
}

test "offered names stay inside the destination" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    for ([_][]const u8{ "", ".", "..", "../x", "a/b", "a\\b", "/etc" }) |name| {
        try std.testing.expectError(error.UnsafeName, entryName(arena.allocator(), name));
    }
    try std.testing.expectEqualStrings("..foto.jpg", try entryName(arena.allocator(), "..foto.jpg"));
}
