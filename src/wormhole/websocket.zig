const std = @import("std");

const Io = std.Io;
const Sha1 = std.crypto.hash.Sha1;
const base64 = std.base64.standard;

const accept_guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const max_control_payload = 125;

const Opcode = enum(u4) {
    continuation = 0,
    text = 1,
    binary = 2,
    close = 8,
    ping = 9,
    pong = 10,
    _,
};

const Header = packed struct(u16) {
    length: u7,
    masked: bool,
    opcode: Opcode,
    reserved: u3 = 0,
    fin: bool,
};

pub const Url = struct {
    host: []const u8,
    port: u16,
    path: []const u8,

    pub fn parse(url: []const u8) error{UnsupportedUrl}!Url {
        const scheme = "ws://";
        if (!std.mem.startsWith(u8, url, scheme)) {
            return error.UnsupportedUrl;
        }

        const rest = url[scheme.len..];
        const slash = std.mem.indexOfScalar(u8, rest, '/') orelse rest.len;
        const authority = rest[0..slash];
        const path = if (slash == rest.len) "/" else rest[slash..];
        const colon = std.mem.lastIndexOfScalar(u8, authority, ':');
        const host = authority[0 .. colon orelse authority.len];
        const port = if (colon) |at|
            std.fmt.parseInt(u16, authority[at + 1 ..], 10) catch return error.UnsupportedUrl
        else
            80;

        if (host.len == 0) {
            return error.UnsupportedUrl;
        }

        return .{ .host = host, .port = port, .path = path };
    }
};

pub const WebSocket = struct {
    io: Io,
    stream: Io.net.Stream,
    reader: Io.net.Stream.Reader,
    writer: Io.net.Stream.Writer,
    read_buffer: [4096]u8,
    write_buffer: [4096]u8,

    // NOTE: the reader and writer point into `socket`, so it must not move until `close`.
    pub fn connect(socket: *WebSocket, io: Io, url: Url) !void {
        const host: Io.net.HostName = try .init(url.host);
        const stream = try host.connect(io, url.port, .{ .mode = .stream });
        errdefer stream.close(io);

        socket.io = io;
        socket.stream = stream;
        socket.reader = stream.reader(io, &socket.read_buffer);
        socket.writer = stream.writer(io, &socket.write_buffer);
        try socket.handshake(url);
    }

    pub fn close(socket: *WebSocket) void {
        socket.writeFrame(.close, &.{ 0x03, 0xe8 }) catch {};
        socket.stream.close(socket.io);
    }

    pub fn writeText(socket: *WebSocket, payload: []const u8) !void {
        try socket.writeFrame(.text, payload);
    }

    pub fn readText(socket: *WebSocket, buffer: []u8) ![]u8 {
        const reader = &socket.reader.interface;
        var length: usize = 0;

        while (true) {
            const header: Header = @bitCast(try reader.takeInt(u16, .big));
            if (header.reserved != 0 or header.masked) {
                return error.InvalidWebSocketFrame;
            }

            const payload_length: u64 = switch (header.length) {
                126 => try reader.takeInt(u16, .big),
                127 => try reader.takeInt(u64, .big),
                else => header.length,
            };

            switch (header.opcode) {
                .text, .continuation => {
                    if (payload_length > buffer.len - length) {
                        return error.MessageTooLarge;
                    }

                    const end = length + @as(usize, @intCast(payload_length));
                    try reader.readSliceAll(buffer[length..end]);
                    length = end;
                    if (header.fin) {
                        return buffer[0..length];
                    }
                },
                .ping, .pong => {
                    if (payload_length > max_control_payload) {
                        return error.InvalidWebSocketFrame;
                    }

                    var payload: [max_control_payload]u8 = undefined;
                    const received = payload[0..@intCast(payload_length)];
                    try reader.readSliceAll(received);
                    if (header.opcode == .ping) {
                        try socket.writeFrame(.pong, received);
                    }
                },
                .close => return error.ConnectionClosed,
                else => return error.InvalidWebSocketFrame,
            }
        }
    }

    fn handshake(socket: *WebSocket, url: Url) !void {
        var nonce: [16]u8 = undefined;
        socket.io.random(&nonce);
        var key: [base64.Encoder.calcSize(nonce.len)]u8 = undefined;
        _ = base64.Encoder.encode(&key, &nonce);

        const writer = &socket.writer.interface;
        try writer.print(
            "GET {s} HTTP/1.1\r\n" ++
                "Host: {s}:{d}\r\n" ++
                "Upgrade: websocket\r\n" ++
                "Connection: Upgrade\r\n" ++
                "Sec-WebSocket-Key: {s}\r\n" ++
                "Sec-WebSocket-Version: 13\r\n" ++
                "\r\n",
            .{ url.path, url.host, url.port, &key },
        );
        try writer.flush();

        var digest: [Sha1.digest_length]u8 = undefined;
        var sha = Sha1.init(.{});
        sha.update(&key);
        sha.update(accept_guid);
        sha.final(&digest);
        var accept: [base64.Encoder.calcSize(digest.len)]u8 = undefined;
        _ = base64.Encoder.encode(&accept, &digest);

        const reader = &socket.reader.interface;
        const status = try reader.takeDelimiterInclusive('\n');
        if (!std.mem.startsWith(u8, status, "HTTP/1.1 101")) {
            return error.UpgradeRefused;
        }

        var accepted = false;
        while (true) {
            const line = std.mem.trimEnd(u8, try reader.takeDelimiterInclusive('\n'), "\r\n");
            if (line.len == 0) {
                break;
            }

            const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
            if (std.ascii.eqlIgnoreCase(line[0..colon], "sec-websocket-accept")) {
                const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
                accepted = std.mem.eql(u8, value, &accept);
            }
        }

        if (!accepted) {
            return error.UpgradeRefused;
        }
    }

    fn writeFrame(socket: *WebSocket, opcode: Opcode, payload: []const u8) !void {
        const writer = &socket.writer.interface;
        const header: Header = .{
            .opcode = opcode,
            .fin = true,
            .masked = true,
            .length = if (payload.len < 126)
                @intCast(payload.len)
            else if (payload.len <= std.math.maxInt(u16))
                126
            else
                127,
        };
        try writer.writeInt(u16, @bitCast(header), .big);
        if (header.length == 126) {
            try writer.writeInt(u16, @intCast(payload.len), .big);
        }
        if (header.length == 127) {
            try writer.writeInt(u64, payload.len, .big);
        }

        var mask: [4]u8 = undefined;
        socket.io.random(&mask);
        try writer.writeAll(&mask);

        var chunk: [512]u8 = undefined;
        var offset: usize = 0;
        while (offset < payload.len) {
            const part = payload[offset..@min(payload.len, offset + chunk.len)];
            for (part, 0..) |byte, i| {
                chunk[i] = byte ^ mask[(offset + i) % mask.len];
            }
            try writer.writeAll(chunk[0..part.len]);
            offset += part.len;
        }

        try writer.flush();
    }
};

test "url defaults and rejects other schemes" {
    const url = try Url.parse("ws://relay.magic-wormhole.io:4000/v1");
    try std.testing.expectEqualStrings("relay.magic-wormhole.io", url.host);
    try std.testing.expectEqual(4000, url.port);
    try std.testing.expectEqualStrings("/v1", url.path);

    try std.testing.expectEqual(80, (try Url.parse("ws://host")).port);
    try std.testing.expectError(error.UnsupportedUrl, Url.parse("wss://host/v1"));
    try std.testing.expectError(error.UnsupportedUrl, Url.parse("ws://:1/"));
}
