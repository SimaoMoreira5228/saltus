const std = @import("std");

const protocol = @import("protocol.zig");
const tls = @import("tls.zig");

const Io = std.Io;
const IpAddress = Io.net.IpAddress;

pub const Response = struct {
    status: std.http.Status,
    body: []const u8,
};

pub const Client = struct {
    io: Io,
    arena: std.mem.Allocator,
    identity: *tls.Identity,
    address: IpAddress,
    expected: ?tls.Fingerprint,
    connection: *tls.Connection,
    connected: bool,
    peer: tls.Fingerprint,

    pub fn init(
        io: Io,
        arena: std.mem.Allocator,
        identity: *tls.Identity,
        address: IpAddress,
        expected: ?tls.Fingerprint,
    ) !Client {
        return .{
            .io = io,
            .arena = arena,
            .identity = identity,
            .address = address,
            .expected = expected,
            .connection = try arena.create(tls.Connection),
            .connected = false,
            .peer = undefined,
        };
    }

    pub fn close(client: *Client) void {
        if (client.connected) {
            client.connection.close();
            client.connected = false;
        }
    }

    // NOTE: the caller writes exactly `length` bytes to the returned writer, then calls `finish`.
    pub fn begin(client: *Client, target: []const u8, length: u64) !*Io.Writer {
        try client.connect();

        const writer = &client.connection.writer;
        try writer.print(
            "POST {s} HTTP/1.1\r\n" ++
                "Host: {f}\r\n" ++
                "Content-Type: application/json\r\n" ++
                "Content-Length: {d}\r\n\r\n",
            .{ target, client.address, length },
        );
        return writer;
    }

    // NOTE: HTTP parsing turns a canceled read into a generic failure, which callers must not see.
    pub fn finish(client: *Client) !Response {
        errdefer client.close();
        return client.exchange() catch |err| {
            return if (client.connection.canceled) error.Canceled else err;
        };
    }

    fn exchange(client: *Client) !Response {
        try client.connection.writer.flush();

        var http: std.http.Reader = .{
            .in = &client.connection.reader,
            .state = .ready,
            .interface = undefined,
            .max_head_len = client.connection.reader.buffer.len,
            .side = .response,
        };
        const head = try std.http.Client.Response.Head.parse(try http.receiveHead());
        const status = head.status;
        const keep_alive = head.keep_alive;

        var body: []const u8 = "";
        if (status != .no_content) {
            const length = head.content_length;
            var buffer: [4096]u8 = undefined;
            const reader = http.bodyReader(&buffer, head.transfer_encoding, length);
            body = try reader.allocRemaining(client.arena, .limited(protocol.max_json));
        }

        if (!keep_alive) {
            client.close();
        }
        return .{ .status = status, .body = body };
    }

    pub fn post(client: *Client, target: []const u8, body: []const u8) !Response {
        const writer = try client.begin(target, body.len);
        try writer.writeAll(body);
        return client.finish();
    }

    // SECURITY: a device found by discovery must present the certificate it announced.
    fn connect(client: *Client) !void {
        if (client.connected) {
            return;
        }

        // NOTE: std reports a Windows connect timeout as `Unexpected`, so every failure maps here.
        const stream = client.address.connect(client.io, .{ .mode = .stream }) catch |err| {
            return if (err == error.Canceled) error.Canceled else error.PeerUnreachable;
        };
        try client.connection.open(client.io, stream, client.identity, .client);
        client.connected = true;
        errdefer client.close();

        try client.connection.handshake();
        client.peer = try client.connection.peerFingerprint();
        if (client.expected) |expected| {
            if (!std.ascii.eqlIgnoreCase(&expected, &client.peer)) {
                return error.FingerprintMismatch;
            }
        }
        client.expected = client.peer;
    }
};
