const std = @import("std");

const keys = @import("../wormhole/keys.zig");
const records = @import("../wormhole/records.zig");
const sessions = @import("../wormhole/session.zig");
const transit = @import("../wormhole/transit.zig");

const Io = std.Io;
const Session = sessions.Session;

pub const Channel = struct {
    io: Io,
    stream: Io.net.Stream,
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
        relay: ?transit.Endpoint,
    ) !*Channel {
        var route: transit.Transit = try .open(
            io,
            session.arena,
            .sender,
            session.transitKey(),
            relay,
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
        return init(io, session, link, .sender);
    }

    pub fn accept(
        io: Io,
        session: *Session,
        peer: transit.Info,
        relay: ?transit.Endpoint,
    ) !*Channel {
        var route: transit.Transit = try .open(
            io,
            session.arena,
            .receiver,
            session.transitKey(),
            relay,
        );
        defer route.close(io);

        try session.send(.{ .transit = route.info });
        try session.send(.{ .answer = sessions.Answer{ .file_ack = "ok" } });

        const link = try route.connect(io, peer);
        return init(io, session, link, .receiver);
    }

    pub fn close(channel: *Channel) void {
        channel.stream.close(channel.io);
    }

    fn init(io: Io, session: *Session, link: transit.Link, role: transit.Role) !*Channel {
        errdefer link.stream.close(io);

        const arena = session.arena;
        const key = session.transitKey();
        const sender_key = keys.derive(key, "transit_record_sender_key");
        const receiver_key = keys.derive(key, "transit_record_receiver_key");

        const channel = try arena.create(Channel);
        channel.io = io;
        channel.stream = link.stream;
        channel.route = link.route;
        channel.reader = link.stream.reader(io, &channel.read_buffer);
        channel.writer = link.stream.writer(io, &.{});
        channel.incoming = try .init(
            arena,
            &channel.reader.interface,
            if (role == .sender) receiver_key else sender_key,
        );
        channel.outgoing = try .init(
            arena,
            &channel.writer.interface,
            if (role == .sender) sender_key else receiver_key,
        );

        std.log.info("connected: {t}", .{link.route});
        return channel;
    }
};
