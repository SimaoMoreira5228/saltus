const std = @import("std");

const interfaces = @import("../wormhole/interfaces.zig");
const Client = @import("client.zig").Client;
const protocol = @import("protocol.zig");
const tls = @import("tls.zig");

const Io = std.Io;
const IpAddress = Io.net.IpAddress;

const batch = 64;
const connect_timeout: Io.Duration = .fromMilliseconds(600);
const register_timeout: Io.Duration = .fromSeconds(2);

// NOTE: LocalSend's way around a network that drops multicast: ask every neighbour directly.
// SECURITY: uses TLS, so no server may be running beside it.
pub fn run(io: Io, arena: std.mem.Allocator, identity: *tls.Identity, collector: anytype) !void {
    var buffer: [interfaces.max_addresses]interfaces.Address = undefined;
    const addresses = interfaces.collect(&buffer);

    for (addresses, 0..) |address, i| {
        if (address != .ip4 or !private(address.ip4) or sharesSubnet(addresses[0..i], address.ip4)) {
            continue;
        }

        var open: [254][4]u8 = undefined;
        for (try listening(io, address.ip4, &open)) |host| {
            const target: IpAddress = .{ .ip4 = .{ .bytes = host, .port = protocol.port } };
            try register(io, arena, identity, target, collector);
        }
    }
}

// NOTE: other ranges are VPNs or the open internet, which are nobody's local network.
fn private(host: [4]u8) bool {
    return host[0] == 10 or
        (host[0] == 172 and host[1] & 0xf0 == 16) or
        (host[0] == 192 and host[1] == 168);
}

fn sharesSubnet(earlier: []const interfaces.Address, host: [4]u8) bool {
    for (earlier) |address| {
        if (address == .ip4 and std.mem.eql(u8, address.ip4[0..3], host[0..3])) {
            return true;
        }
    }
    return false;
}

const Probe = union(enum) {
    host: ?[4]u8,
    late: Io.Cancelable!void,
};

// NOTE: assumes a /24, which is what home and office networks nearly always are.
fn listening(io: Io, own: [4]u8, out: *[254][4]u8) ![]const [4]u8 {
    var count: usize = 0;
    var first: usize = 1;
    while (first <= out.len) : (first += batch) {
        var results: [batch + 1]Probe = undefined;
        var select: Io.Select(Probe) = .init(io, &results);
        defer select.cancelDiscard();

        var pending: usize = 0;
        for (first..@min(first + batch, out.len + 1)) |last| {
            const host: [4]u8 = .{ own[0], own[1], own[2], @intCast(last) };
            try select.concurrent(.host, reach, .{ io, host });
            pending += 1;
        }
        try select.concurrent(.late, Io.sleep, .{ io, connect_timeout, .awake });

        while (pending != 0) {
            switch (try select.await()) {
                .host => |reached| {
                    pending -= 1;
                    const host = reached orelse continue;
                    out[count] = host;
                    count += 1;
                },
                .late => break,
            }
        }
    }

    return out[0..count];
}

fn reach(io: Io, host: [4]u8) ?[4]u8 {
    const address: IpAddress = .{ .ip4 = .{ .bytes = host, .port = protocol.port } };
    const stream = address.connect(io, .{ .mode = .stream }) catch return null;
    stream.close(io);
    return host;
}

const Registering = union(enum) {
    reply: anyerror![]const u8,
    late: Io.Cancelable!void,
};

// NOTE: whatever else answers on this port is skipped.
fn register(
    io: Io,
    arena: std.mem.Allocator,
    identity: *tls.Identity,
    address: IpAddress,
    collector: anytype,
) !void {
    var client: Client = try .init(io, arena, identity, address, null);
    defer client.close();

    const body = body: {
        var results: [2]Registering = undefined;
        var select: Io.Select(Registering) = .init(io, &results);
        defer select.cancelDiscard();

        try select.concurrent(.reply, ask, .{ &client, collector.own_reply });
        try select.concurrent(.late, Io.sleep, .{ io, register_timeout, .awake });
        switch (try select.await()) {
            .reply => |reply| break :body reply catch return,
            .late => return,
        }
    };

    var device = protocol.parse(protocol.Device, arena, body) catch return;
    // SECURITY: the certificate says who answered, whatever the body claims.
    device.fingerprint = &client.peer;
    device.protocol = null;
    device.port = null;
    try collector.add(device, address);
}

fn ask(client: *Client, own: []const u8) anyerror![]const u8 {
    const response = try client.post(protocol.register_route, own);
    if (response.status != .ok) {
        return error.NotLocalSend;
    }
    return response.body;
}

test "only private networks are swept, each once" {
    try std.testing.expect(private(.{ 192, 168, 1, 7 }));
    try std.testing.expect(private(.{ 172, 31, 0, 1 }));
    try std.testing.expect(!private(.{ 172, 32, 0, 1 }));
    try std.testing.expect(!private(.{ 100, 99, 78, 64 }));

    const earlier: []const interfaces.Address = &.{.{ .ip4 = .{ 10, 0, 0, 2 } }};
    try std.testing.expect(sharesSubnet(earlier, .{ 10, 0, 0, 9 }));
    try std.testing.expect(!sharesSubnet(earlier, .{ 10, 0, 1, 9 }));
}
