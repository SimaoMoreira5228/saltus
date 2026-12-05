const std = @import("std");

const websocket = @import("websocket.zig");

const max_server_message = 256 * 1024;
const max_pending = 64;

pub const Mood = enum { happy, lonely, scary, errory };

const ServerMessage = struct {
    type: []const u8,
    @"error": ?[]const u8 = null,
    welcome: ?struct {
        @"error": ?[]const u8 = null,
    } = null,
    nameplate: ?[]const u8 = null,
    mailbox: ?[]const u8 = null,
    side: ?[]const u8 = null,
    phase: ?[]const u8 = null,
    body: ?[]const u8 = null,
};

pub const PeerMessage = struct {
    side: []const u8,
    phase: []const u8,
    body: []const u8,
};

pub const Mailbox = struct {
    arena: std.mem.Allocator,
    socket: websocket.WebSocket,
    side: [10]u8,
    mailbox_id: []const u8,
    buffer: []u8,
    pending: [max_pending]PeerMessage,
    pending_count: usize,

    // NOTE: the socket points into itself, so `mailbox` must not move.
    pub fn connect(
        mailbox: *Mailbox,
        io: std.Io,
        arena: std.mem.Allocator,
        url: []const u8,
        app_id: []const u8,
    ) !void {
        mailbox.arena = arena;
        mailbox.mailbox_id = "";
        mailbox.pending_count = 0;
        mailbox.buffer = try arena.alloc(u8, max_server_message);

        var side: [5]u8 = undefined;
        io.random(&side);
        mailbox.side = std.fmt.bytesToHex(side, .lower);

        try mailbox.socket.connect(io, try .parse(url));
        errdefer mailbox.socket.close();

        const welcome = try mailbox.expect("welcome");
        if (welcome.welcome) |info| {
            if (info.@"error") |reason| {
                std.log.err("mailbox server: {s}", .{reason});
                return error.MailboxRefused;
            }
        }

        try mailbox.command(.{ .type = "bind", .appid = app_id, .side = &mailbox.side });
    }

    pub fn allocate(mailbox: *Mailbox) ![]const u8 {
        try mailbox.command(.{ .type = "allocate" });
        const reply = try mailbox.expect("allocated");
        return reply.nameplate orelse error.InvalidServerMessage;
    }

    pub fn join(mailbox: *Mailbox, nameplate: []const u8) !void {
        try mailbox.command(.{ .type = "claim", .nameplate = nameplate });
        const reply = try mailbox.expect("claimed");
        mailbox.mailbox_id = reply.mailbox orelse return error.InvalidServerMessage;
        try mailbox.command(.{ .type = "open", .mailbox = mailbox.mailbox_id });
    }

    pub fn release(mailbox: *Mailbox, nameplate: []const u8) !void {
        try mailbox.command(.{ .type = "release", .nameplate = nameplate });
    }

    pub fn add(mailbox: *Mailbox, phase: []const u8, body_hex: []const u8) !void {
        try mailbox.command(.{ .type = "add", .phase = phase, .body = body_hex });
    }

    pub fn take(mailbox: *Mailbox, phase: []const u8) !PeerMessage {
        while (true) {
            for (mailbox.pending[0..mailbox.pending_count], 0..) |message, i| {
                if (std.mem.eql(u8, message.phase, phase)) {
                    mailbox.pending_count -= 1;
                    mailbox.pending[i] = mailbox.pending[mailbox.pending_count];
                    return message;
                }
            }

            _ = try mailbox.receive();
        }
    }

    pub fn close(mailbox: *Mailbox, mood: Mood) void {
        if (mailbox.mailbox_id.len != 0) {
            const request = .{
                .type = "close",
                .mailbox = mailbox.mailbox_id,
                .mood = @tagName(mood),
            };
            if (mailbox.command(request)) {
                _ = mailbox.expect("closed") catch {};
            } else |_| {}
        }

        mailbox.socket.close();
    }

    fn command(mailbox: *Mailbox, request: anytype) !void {
        const json = try std.json.Stringify.valueAlloc(mailbox.arena, request, .{});
        try mailbox.socket.writeText(json);
    }

    fn expect(mailbox: *Mailbox, kind: []const u8) !ServerMessage {
        while (true) {
            const message = try mailbox.receive();
            if (std.mem.eql(u8, message.type, kind)) {
                return message;
            }
        }
    }

    fn receive(mailbox: *Mailbox) !ServerMessage {
        const text = try mailbox.socket.readText(mailbox.buffer);
        const message = try std.json.parseFromSliceLeaky(
            ServerMessage,
            mailbox.arena,
            text,
            .{ .ignore_unknown_fields = true, .allocate = .alloc_always },
        );

        if (std.mem.eql(u8, message.type, "error")) {
            std.log.err("mailbox server: {s}", .{message.@"error" orelse "unknown error"});
            return error.MailboxRefused;
        }

        if (std.mem.eql(u8, message.type, "message")) {
            try mailbox.keep(message);
        }

        return message;
    }

    fn keep(mailbox: *Mailbox, message: ServerMessage) !void {
        const side = message.side orelse return error.InvalidServerMessage;
        if (std.mem.eql(u8, side, &mailbox.side)) {
            return;
        }

        if (mailbox.pending_count == max_pending) {
            return error.TooManyMessages;
        }

        mailbox.pending[mailbox.pending_count] = .{
            .side = side,
            .phase = message.phase orelse return error.InvalidServerMessage,
            .body = message.body orelse return error.InvalidServerMessage,
        };
        mailbox.pending_count += 1;
    }
};
