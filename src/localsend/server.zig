const std = @import("std");

const tls = @import("tls.zig");

const Io = std.Io;

const head_timeout: Io.Duration = .fromSeconds(10);

pub const Exchange = struct {
    address: Io.net.IpAddress,
    request: std.http.Server.Request,

    pub fn reply(exchange: *Exchange, status: std.http.Status, body: []const u8) !void {
        try exchange.request.respond(body, .{
            .status = status,
            .keep_alive = false,
            .extra_headers = &.{.{ .name = "content-type", .value = "application/json" }},
        });
    }
};

const Outcome = union(enum) {
    head: anyerror!std.http.Server.Request,
    timeout: Io.Cancelable!void,
};

// NOTE: one connection and one request at a time, as mbedTLS is built without threading.
pub const Server = struct {
    io: Io,
    identity: *tls.Identity,
    listener: Io.net.Server,
    connection: *tls.Connection,

    pub fn listen(
        io: Io,
        arena: std.mem.Allocator,
        identity: *tls.Identity,
        preferred_port: u16,
    ) !Server {
        const preferred: Io.net.IpAddress = .{ .ip4 = .unspecified(preferred_port) };
        const listener = preferred.listen(io, .{}) catch |err| switch (err) {
            error.AddressInUse => fallback: {
                const any: Io.net.IpAddress = .{ .ip4 = .unspecified(0) };
                break :fallback try any.listen(io, .{});
            },
            else => return err,
        };

        return .{
            .io = io,
            .identity = identity,
            .listener = listener,
            .connection = try arena.create(tls.Connection),
        };
    }

    pub fn deinit(server: *Server) void {
        server.listener.deinit(server.io);
    }

    pub fn port(server: *const Server) u16 {
        return server.listener.socket.address.getPort();
    }

    // NOTE: a client that fails only costs its own connection; errors of `handler` are returned.
    pub fn serve(server: *Server, handler: anytype) !void {
        const stream = try server.listener.accept(server.io);
        const address = stream.socket.address;
        try server.connection.open(server.io, stream, server.identity, .server);
        defer server.connection.close();

        var http: std.http.Server = undefined;
        const request = server.receiveHead(&http) catch |err| {
            if (err == error.Canceled) {
                return error.Canceled;
            }
            std.log.debug("{f}: {t}", .{ address, err });
            return;
        };

        var exchange: Exchange = .{ .address = address, .request = request };
        try handler.handle(&exchange);
    }

    fn receiveHead(server: *Server, http: *std.http.Server) !std.http.Server.Request {
        var results: [2]Outcome = undefined;
        var select: Io.Select(Outcome) = .init(server.io, &results);
        defer select.cancelDiscard();

        try select.concurrent(.head, readHead, .{ server.connection, http });
        try select.concurrent(.timeout, Io.sleep, .{ server.io, head_timeout, .awake });

        switch (try select.await()) {
            .head => |head| return head,
            .timeout => return error.Timeout,
        }
    }

    fn readHead(connection: *tls.Connection, http: *std.http.Server) anyerror!std.http.Server.Request {
        try connection.handshake();
        http.* = .init(&connection.reader, &connection.writer);
        return http.receiveHead();
    }
};
