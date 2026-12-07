const std = @import("std");

const iroh = @import("../wormhole/iroh.zig");
const keys = @import("../wormhole/keys.zig");
const records = @import("../wormhole/records.zig");
const sessions = @import("../wormhole/session.zig");
const transit = @import("../wormhole/transit.zig");

const Io = std.Io;
const Session = sessions.Session;

pub const Channel = struct {
    io: Io,
    link: transit.Link,
    route: transit.Route,
    reader: Io.net.Stream.Reader,
    writer: Io.net.Stream.Writer,
    read_buffer: [64 * 1024]u8,
    incoming: records.RecordReader,
    outgoing: records.RecordWriter,

    pub fn offer(
        io: Io,
        session: *Session,
        offered: sessions.Offer,
        relays: transit.Relays,
        prepared: *?*iroh.Endpoint,
    ) !*Channel {
        // NOTE: taken from `prepared`, so whoever opened it only closes it if nobody took it.
        var endpoint: ?*iroh.Endpoint = null;
        if (session.peer_takes_iroh) {
            endpoint = prepared.*;
            prepared.* = null;
        }

        var route: transit.Transit = try .open(
            io,
            session.arena,
            .sender,
            session.transitKey(),
            relays.transit,
            endpoint,
        );
        defer route.close(io);

        try session.send(.{ .transit = route.info });
        try session.send(.{ .offer = offered });

        var peer: ?transit.Info = null;
        var accepted = false;
        while (peer == null or !accepted) {
            const message = try session.receive();
            if (message.transit) |info| {
                peer = info;
            }
            if (message.answer) |answer| {
                if (!std.mem.eql(u8, answer.file_ack orelse "", "ok")) {
                    return error.Rejected;
                }
                accepted = true;
            }
        }

        const link = try route.connect(io, peer.?);
        return open(io, session.arena, session.transitKey(), link, .sender);
    }

    pub fn accept(
        io: Io,
        session: *Session,
        peer: transit.Info,
        relays: transit.Relays,
    ) !*Channel {
        const endpoint = if (session.peer_takes_iroh)
            transit.openIroh(session.arena, relays.iroh)
        else
            null;

        var route: transit.Transit = try .open(
            io,
            session.arena,
            .receiver,
            session.transitKey(),
            relays.transit,
            endpoint,
        );
        defer route.close(io);

        try session.send(.{ .transit = route.info });
        try session.send(.{ .answer = sessions.Answer{ .file_ack = "ok" } });

        const link = try route.connect(io, peer);
        return open(io, session.arena, session.transitKey(), link, .receiver);
    }

    pub fn close(channel: *Channel) void {
        channel.link.close(channel.io);
    }

    // NOTE: takes ownership of `link`; `key` is a secret only the two ends of it have.
    pub fn open(
        io: Io,
        arena: std.mem.Allocator,
        key: keys.Key,
        link: transit.Link,
        role: transit.Role,
    ) !*Channel {
        errdefer link.close(io);

        const sender_key = keys.derive(key, "transit_record_sender_key");
        const receiver_key = keys.derive(key, "transit_record_receiver_key");

        const channel = try arena.create(Channel);
        channel.io = io;
        channel.link = link;
        channel.route = link.route;

        const reader: *Io.Reader, const writer: *Io.Writer = switch (link.transport) {
            .tcp => |stream| ends: {
                channel.reader = stream.reader(io, &channel.read_buffer);
                channel.writer = stream.writer(io, &.{});
                break :ends .{ &channel.reader.interface, &channel.writer.interface };
            },
            .iroh => |endpoint| .{ &endpoint.reader, &endpoint.writer },
        };
        channel.incoming = try .init(
            arena,
            reader,
            if (role == .sender) receiver_key else sender_key,
        );
        channel.outgoing = try .init(
            arena,
            writer,
            if (role == .sender) sender_key else receiver_key,
        );

        std.log.info("connected: {s}", .{link.route.label()});
        return channel;
    }
};
