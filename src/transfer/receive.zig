const std = @import("std");

const sessions = @import("../wormhole/session.zig");
const transit = @import("../wormhole/transit.zig");
const Channel = @import("channel.zig").Channel;
const disk = @import("disk.zig");
const Meter = @import("meter.zig").Meter;

const Io = std.Io;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Session = sessions.Session;

pub const Kind = enum { text, file, directory, stream, chunks };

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
            if (known.stream != null) {
                return .{ .kind = .stream, .offer = known, .peer = peer };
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

    // NOTE: nothing can be taken back from a pipe, so only the exit status tells it is whole.
    pub fn pipe(
        incoming: *const Incoming,
        io: Io,
        session: *Session,
        relay: ?transit.Endpoint,
        meter: *Meter,
    ) !void {
        const channel: *Channel = try .accept(io, session, incoming.peer.?, relay);
        defer channel.close();

        var body: Body = .{ .channel = channel, .hasher = .init(.{}) };
        var output = Io.File.stdout().writerStreaming(io, &.{});
        const copied = switch (incoming.kind) {
            .file => body.copy(incoming.offer.file.?.filesize, &output.interface, meter),
            .stream => body.drain(&output.interface, meter),
            .text, .directory, .chunks => unreachable,
        };
        copied catch |err| {
            return if (output.err != null) error.OutputFailed else err;
        };

        try body.acknowledge();
    }

    pub fn accept(
        incoming: *const Incoming,
        io: Io,
        session: *Session,
        directory: []const u8,
        replace: bool,
        relay: ?transit.Endpoint,
        meter: *Meter,
    ) !void {
        const arena = session.arena;
        const root = try arena.dupeSentinel(u8, directory, 0);
        const name = try disk.entryName(arena, switch (incoming.kind) {
            .file => incoming.offer.file.?.filename,
            .directory => incoming.offer.directory.?.dirname,
            .stream => incoming.offer.stream.?.name,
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
            try body.copy(incoming.offer.file.?.filesize, &destination, meter);
            try destination.commit();
            return body.acknowledge();
        }

        if (incoming.kind == .stream) {
            try destination.beginFile(name);
            try body.drain(&destination, meter);
            try destination.commit();
            return body.acknowledge();
        }

        const offer = incoming.offer.directory.?;
        const zip_path = try disk.temporaryPath(io, arena, directory);
        const zip = try Io.Dir.cwd().createFile(io, zip_path, .{ .exclusive = true });
        defer Io.Dir.cwd().deleteFile(io, zip_path) catch |err| {
            std.log.warn("could not remove {s}: {t}", .{ zip_path, err });
        };
        {
            defer zip.close(io);
            var writer = zip.writerStreaming(io, &.{});
            try body.copy(offer.zipsize, &writer.interface, meter);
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
    fn copy(body: *Body, size: u64, sink: anytype, meter: *Meter) !void {
        meter.begin("receiving", size, body.channel.route);
        errdefer meter.end();

        var received: u64 = 0;
        while (received < size) {
            const data = try body.channel.incoming.next();
            if (data.len > size - received) {
                return error.TooMuchData;
            }

            body.hasher.update(data);
            try sink.writeAll(data);
            received += data.len;
            meter.update(received);
        }
        meter.end();
    }

    // NOTE: a stream has no size to hold the sender to; it ends with an empty record.
    fn drain(body: *Body, sink: anytype, meter: *Meter) !void {
        meter.begin("receiving", Meter.unknown, body.channel.route);
        errdefer meter.end();

        var received: u64 = 0;
        while (true) {
            const data = try body.channel.incoming.next();
            if (data.len == 0) {
                break;
            }

            body.hasher.update(data);
            try sink.writeAll(data);
            received += data.len;
            meter.update(received);
        }
        meter.end();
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
