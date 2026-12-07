const std = @import("std");

const interfaces = @import("interfaces.zig");
const iroh = @import("iroh.zig");
const keys = @import("keys.zig");

const Io = std.Io;
const Stream = Io.net.Stream;
const IpAddress = Io.net.IpAddress;

pub const public_relay = "transit.magic-wormhole.io:4001";

const max_candidates = 24;
const acceptors = 2;
const families = 2;
const relay_head_start: Io.Duration = .fromSeconds(2);
const connect_timeout: Io.Duration = .fromSeconds(30);

pub const Role = enum { sender, receiver };

pub const Route = enum {
    direct,
    relay,
    iroh,
    iroh_relay,

    pub fn label(route: Route) []const u8 {
        return switch (route) {
            .direct => "direct",
            .relay => "relay",
            .iroh => "iroh",
            .iroh_relay => "iroh relay",
        };
    }
};

pub const Ability = struct {
    type: []const u8,
};

pub const Hint = struct {
    type: []const u8,
    hostname: ?[]const u8 = null,
    port: ?u16 = null,
    priority: ?f64 = null,
    hints: ?[]const Hint = null,
};

pub const Info = struct {
    @"abilities-v1": []const Ability = &.{},
    @"hints-v1": []const Hint = &.{},
    @"saltus-iroh": ?[]const u8 = null,
};

pub const Endpoint = struct {
    host: []const u8,
    port: u16,

    pub fn parse(text: []const u8) error{InvalidAddress}!Endpoint {
        const colon = std.mem.lastIndexOfScalar(u8, text, ':') orelse return error.InvalidAddress;
        const port = std.fmt.parseInt(u16, text[colon + 1 ..], 10) catch return error.InvalidAddress;
        const host = std.mem.trim(u8, text[0..colon], "[]");
        if (host.len == 0) {
            return error.InvalidAddress;
        }

        return .{ .host = host, .port = port };
    }
};

pub const Link = struct {
    transport: union(enum) {
        tcp: Stream,
        iroh: *iroh.Endpoint,
    },
    route: Route,

    pub fn close(link: Link, io: Io) void {
        switch (link.transport) {
            .tcp => |stream| stream.close(io),
            .iroh => |endpoint| endpoint.close(),
        }
    }
};

const Candidate = struct {
    endpoint: Endpoint,
    route: Route,
};

const Handshake = struct {
    role: Role,
    sender: [87]u8,
    receiver: [89]u8,
    relay: [104]u8,

    fn init(io: Io, role: Role, key: keys.Key) Handshake {
        var handshake: Handshake = .{
            .role = role,
            .sender = undefined,
            .receiver = undefined,
            .relay = undefined,
        };

        var side: [8]u8 = undefined;
        io.random(&side);
        fill(&handshake.sender, "transit sender {x} ready\n\n", .{
            &keys.derive(key, "transit_sender"),
        });
        fill(&handshake.receiver, "transit receiver {x} ready\n\n", .{
            &keys.derive(key, "transit_receiver"),
        });
        fill(&handshake.relay, "please relay {x} for side {x}\n", .{
            &keys.derive(key, "transit_relay_token"),
            &side,
        });
        return handshake;
    }

    fn fill(line: []u8, comptime format: []const u8, args: anytype) void {
        const written = std.fmt.bufPrint(line, format, args) catch unreachable;
        std.debug.assert(written.len == line.len);
    }

    fn perform(handshake: *const Handshake, io: Io, stream: Stream, route: Route) !void {
        var write_buffer: [128]u8 = undefined;
        var writer = stream.writer(io, &write_buffer);
        // NOTE: unbuffered, so nothing past the handshake is consumed before records start.
        var reader = stream.reader(io, &.{});

        handshake.exchange(&writer.interface, &reader.interface, route) catch |err| {
            // NOTE: a cancel request is delivered only once, so losing it in the generic stream
            // error would leave an acceptor blocked forever.
            if (err == error.ReadFailed) {
                if (reader.err.? == error.Canceled) {
                    return error.Canceled;
                }
            }
            if (err == error.WriteFailed) {
                if (writer.err.? == error.Canceled) {
                    return error.Canceled;
                }
            }
            return err;
        };
    }

    fn exchange(
        handshake: *const Handshake,
        writer: *Io.Writer,
        reader: *Io.Reader,
        route: Route,
    ) !void {
        if (route == .relay) {
            try send(writer, &handshake.relay);
            try expect(reader, "ok\n");
        }

        switch (handshake.role) {
            .sender => {
                try send(writer, &handshake.sender);
                try expect(reader, &handshake.receiver);
            },
            .receiver => {
                try send(writer, &handshake.receiver);
                try expect(reader, &handshake.sender);
                try expect(reader, "go\n");
            },
        }
    }

    fn send(writer: *Io.Writer, bytes: []const u8) !void {
        try writer.writeAll(bytes);
        try writer.flush();
    }

    fn expect(reader: *Io.Reader, expected: []const u8) !void {
        var buffer: [96]u8 = undefined;
        const received = buffer[0..expected.len];
        try reader.readSliceAll(received);
        if (!std.mem.eql(u8, received, expected)) {
            return error.HandshakeFailed;
        }
    }
};

const Outcome = union(enum) {
    attempt: anyerror!Link,
    timeout: Io.Cancelable!void,
};

pub const Transit = struct {
    handshake: Handshake,
    server: Io.net.Server,
    server6: ?Io.net.Server,
    iroh: ?*iroh.Endpoint,
    relay: ?Endpoint,
    info: Info,

    pub fn open(
        io: Io,
        arena: std.mem.Allocator,
        role: Role,
        key: keys.Key,
        relay: ?Endpoint,
        prepared: ?*iroh.Endpoint,
    ) !Transit {
        const any: IpAddress = .{ .ip4 = .unspecified(0) };
        var server = try any.listen(io, .{});
        errdefer server.deinit(io);

        const any6: IpAddress = .{ .ip6 = .unspecified(0) };
        var server6: ?Io.net.Server = any6.listen(io, .{}) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => null,
        };
        errdefer if (server6) |*listening| {
            listening.deinit(io);
        };

        var buffer: [interfaces.max_addresses]interfaces.Address = undefined;
        var addresses: []const interfaces.Address = interfaces.collect(&buffer);
        if (addresses.len == 0) {
            addresses = &.{.{ .ip4 = .{ 127, 0, 0, 1 } }};
        }

        var hints: std.ArrayList(Hint) = .empty;
        for (addresses) |address| {
            const listening = switch (address) {
                .ip4 => server,
                .ip6 => server6 orelse continue,
            };
            try hints.append(arena, .{
                .type = "direct-tcp-v1",
                .hostname = try hostname(arena, address),
                .port = listening.socket.address.getPort(),
                .priority = 0,
            });
        }

        if (relay) |endpoint| {
            const through = try arena.dupe(Hint, &.{.{
                .type = "direct-tcp-v1",
                .hostname = endpoint.host,
                .port = endpoint.port,
                .priority = 0,
            }});
            try hints.append(arena, .{ .type = "relay-v1", .hints = through });
        }

        const abilities = try arena.dupe(Ability, &.{
            .{ .type = "direct-tcp-v1" },
            .{ .type = "relay-v1" },
        });
        var transit: Transit = .{
            .handshake = .init(io, role, key),
            .server = server,
            .server6 = server6,
            .iroh = prepared,
            .relay = relay,
            .info = .{ .@"abilities-v1" = abilities, .@"hints-v1" = hints.items },
        };
        // NOTE: only the sender is dialled, so the receiver has no address to wait for.
        if (role == .sender) {
            transit.advertiseIroh(arena) catch |err| {
                std.log.warn("iroh is unavailable: {t}", .{err});
            };
        }
        return transit;
    }

    // SECURITY: the address, and the key in it, only travel inside the encrypted mailbox.
    fn advertiseIroh(transit: *Transit, arena: std.mem.Allocator) !void {
        const endpoint = transit.iroh orelse return;
        errdefer {
            endpoint.close();
            transit.iroh = null;
        }

        const buffer = try arena.alloc(u8, iroh.max_address);
        transit.info.@"saltus-iroh" = try endpoint.address(buffer);
    }

    pub fn close(transit: *Transit, io: Io) void {
        transit.server.deinit(io);
        if (transit.server6) |*server6| {
            server6.deinit(io);
        }
        if (transit.iroh) |endpoint| {
            endpoint.close();
        }
    }

    pub fn connect(transit: *Transit, io: Io, peer: Info) !Link {
        var candidates: [max_candidates]Candidate = undefined;
        const count = transit.collectCandidates(peer, &candidates);

        var results: [max_candidates + families * acceptors + 2]Outcome = undefined;
        var select: Io.Select(Outcome) = .init(io, &results);
        defer while (select.cancel()) |outcome| {
            discard(io, outcome);
        };

        // NOTE: runs before the cancel above, which cannot reach a task blocked inside iroh.
        var iroh_won = false;
        defer if (transit.iroh) |endpoint| {
            if (!iroh_won) {
                endpoint.cancel();
            }
        };

        const iroh_peer = peer.@"saltus-iroh";
        const knows_peer = transit.handshake.role == .sender or iroh_peer != null;
        const tries_iroh = transit.iroh != null and knows_peer;

        var has_direct = tries_iroh;
        for (candidates[0..count]) |candidate| {
            has_direct = has_direct or candidate.route == .direct;
        }

        for (candidates[0..count]) |candidate| {
            const delayed = candidate.route == .relay and has_direct;
            const delay: Io.Duration = if (delayed) relay_head_start else .zero;
            try select.concurrent(.attempt, dial, .{ io, &transit.handshake, candidate, delay });
        }
        for (0..acceptors) |_| {
            try select.concurrent(.attempt, accept, .{ io, &transit.handshake, &transit.server });
            if (transit.server6) |*server6| {
                try select.concurrent(.attempt, accept, .{ io, &transit.handshake, server6 });
            }
        }
        if (tries_iroh) {
            try select.concurrent(.attempt, meet, .{
                &transit.handshake,
                transit.iroh.?,
                iroh_peer,
            });
        }
        try select.concurrent(.timeout, Io.sleep, .{ io, connect_timeout, .awake });

        while (true) {
            switch (try select.await()) {
                .attempt => |attempt| {
                    const link = attempt catch continue;
                    errdefer if (link.transport == .tcp) {
                        link.close(io);
                    };

                    if (transit.handshake.role == .sender) {
                        try sendGo(io, link);
                    }
                    if (link.transport == .iroh) {
                        iroh_won = true;
                        transit.iroh = null;
                    }
                    return link;
                },
                .timeout => return error.PeerUnreachable,
            }
        }
    }

    fn collectCandidates(transit: *const Transit, peer: Info, out: []Candidate) usize {
        var count: usize = 0;
        if (transit.relay) |endpoint| {
            addCandidate(out, &count, endpoint, .relay);
        }

        for (peer.@"hints-v1") |hint| {
            if (std.mem.eql(u8, hint.type, "relay-v1")) {
                for (hint.hints orelse &.{}) |inner| {
                    addHint(out, &count, inner, .relay);
                }
                continue;
            }

            addHint(out, &count, hint, .direct);
        }

        return count;
    }

    fn addHint(out: []Candidate, count: *usize, hint: Hint, route: Route) void {
        if (!std.mem.eql(u8, hint.type, "direct-tcp-v1")) {
            return;
        }

        const endpoint: Endpoint = .{
            .host = hint.hostname orelse return,
            .port = hint.port orelse return,
        };
        addCandidate(out, count, endpoint, route);
    }

    fn addCandidate(out: []Candidate, count: *usize, endpoint: Endpoint, route: Route) void {
        if (count.* == out.len) {
            return;
        }

        for (out[0..count.*]) |existing| {
            const same_host = std.mem.eql(u8, existing.endpoint.host, endpoint.host);
            if (same_host and existing.endpoint.port == endpoint.port) {
                return;
            }
        }

        out[count.*] = .{ .endpoint = endpoint, .route = route };
        count.* += 1;
    }
};

pub const Relays = struct {
    transit: ?Endpoint,
    iroh: iroh.Relays,

    // SECURITY: `--no-relay` or a transit relay of one's own keeps iroh off third-party relays too.
    pub fn parse(transit_text: ?[]const u8, own_iroh: ?[]const u8) !Relays {
        const used = if (transit_text) |text| try Endpoint.parse(text) else null;
        if (own_iroh) |url| {
            const uri = std.Uri.parse(url) catch return error.InvalidRelayUrl;
            const web = std.mem.eql(u8, uri.scheme, "https") or std.mem.eql(u8, uri.scheme, "http");
            if (!web or uri.host == null) {
                return error.InvalidRelayUrl;
            }
            return .{ .transit = used, .iroh = .{ .own = url } };
        }

        const public = Endpoint.parse(public_relay) catch unreachable;
        const endpoint = used orelse return .{ .transit = null, .iroh = .none };
        const is_public = endpoint.port == public.port and
            std.mem.eql(u8, endpoint.host, public.host);
        return .{ .transit = used, .iroh = if (is_public) .public else .none };
    }
};

pub fn openIroh(arena: std.mem.Allocator, relays: iroh.Relays) ?*iroh.Endpoint {
    if (!iroh.enabled) {
        return null;
    }

    return iroh.Endpoint.open(arena, relays, null) catch |err| {
        std.log.warn("iroh is unavailable: {t}", .{err});
        return null;
    };
}

fn sendGo(io: Io, link: Link) !void {
    switch (link.transport) {
        .tcp => |stream| {
            var buffer: [8]u8 = undefined;
            var writer = stream.writer(io, &buffer);
            try Handshake.send(&writer.interface, "go\n");
        },
        .iroh => |endpoint| try Handshake.send(&endpoint.writer, "go\n"),
    }
}

// NOTE: only the receiver dials, as one QUIC connection already punches from both ends.
fn meet(
    handshake: *const Handshake,
    endpoint: *iroh.Endpoint,
    peer: ?[]const u8,
) anyerror!Link {
    switch (handshake.role) {
        .sender => try endpoint.accept(""),
        .receiver => try endpoint.connect(peer.?),
    }
    try handshake.exchange(&endpoint.writer, &endpoint.reader, .direct);

    return .{
        .transport = .{ .iroh = endpoint },
        .route = if (endpoint.relayed()) .iroh_relay else .iroh,
    };
}

pub fn hostname(arena: std.mem.Allocator, address: interfaces.Address) ![]const u8 {
    switch (address) {
        .ip4 => |bytes| return std.fmt.allocPrint(arena, "{d}.{d}.{d}.{d}", .{
            bytes[0],
            bytes[1],
            bytes[2],
            bytes[3],
        }),
        .ip6 => |bytes| {
            const unresolved: Io.net.Ip6Address.Unresolved = .{
                .bytes = bytes,
                .interface_name = null,
            };
            return std.fmt.allocPrint(arena, "{f}", .{unresolved});
        },
    }
}

fn dial(io: Io, handshake: *const Handshake, candidate: Candidate, delay: Io.Duration) anyerror!Link {
    try io.sleep(delay, .awake);

    const endpoint = candidate.endpoint;
    const options: IpAddress.ConnectOptions = .{ .mode = .stream };
    const stream = if (IpAddress.parse(endpoint.host, endpoint.port)) |address|
        try address.connect(io, options)
    else |_|
        try (try Io.net.HostName.init(endpoint.host)).connect(io, endpoint.port, options);
    errdefer stream.close(io);

    try handshake.perform(io, stream, candidate.route);
    return .{ .transport = .{ .tcp = stream }, .route = candidate.route };
}

fn accept(io: Io, handshake: *const Handshake, server: *Io.net.Server) anyerror!Link {
    while (true) {
        const stream = try server.accept(io);
        handshake.perform(io, stream, .direct) catch |err| {
            stream.close(io);
            if (err == error.Canceled) {
                return error.Canceled;
            }
            continue;
        };
        return .{ .transport = .{ .tcp = stream }, .route = .direct };
    }
}

fn discard(io: Io, outcome: Outcome) void {
    switch (outcome) {
        .attempt => |attempt| {
            const link = attempt catch return;
            // NOTE: an iroh endpoint stays with `Transit`, which closes it.
            if (link.transport == .tcp) {
                link.close(io);
            }
        },
        .timeout => {},
    }
}

test "endpoint parsing" {
    const endpoint = try Endpoint.parse("[::1]:4001");
    try std.testing.expectEqualStrings("::1", endpoint.host);
    try std.testing.expectEqual(4001, endpoint.port);
    try std.testing.expectError(error.InvalidAddress, Endpoint.parse("host"));
}

test "handshake lines fill their buffers" {
    const handshake: Handshake = .init(std.testing.io, .sender, @splat(1));
    try std.testing.expect(std.mem.endsWith(u8, &handshake.relay, "\n"));
    try std.testing.expect(std.mem.endsWith(u8, &handshake.receiver, " ready\n\n"));
}

test "the relays follow what was asked for" {
    const usual: Relays = try .parse(public_relay, null);
    try std.testing.expectEqual(.public, std.meta.activeTag(usual.iroh));

    const private: Relays = try .parse("relay.example:4001", null);
    try std.testing.expectEqual(.none, std.meta.activeTag(private.iroh));

    const own: Relays = try .parse(public_relay, "https://relay.example");
    try std.testing.expectEqualStrings("https://relay.example", own.iroh.own);
    try std.testing.expectError(error.InvalidRelayUrl, Relays.parse(null, "relay.example"));
}

test "peers meet directly over IPv6" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const io = std.testing.io;

    var sender: Transit = try .open(io, arena.allocator(), .sender, @splat(5), null, null);
    defer sender.close(io);
    var receiver: Transit = try .open(io, arena.allocator(), .receiver, @splat(5), null, null);
    defer receiver.close(io);
    const server6 = sender.server6 orelse return error.SkipZigTest;

    var accepting = try io.concurrent(Transit.connect, .{ &sender, io, Info{} });
    const hints: []const Hint = &.{.{
        .type = "direct-tcp-v1",
        .hostname = "::1",
        .port = server6.socket.address.getPort(),
    }};
    const dialled = try receiver.connect(io, .{ .@"hints-v1" = hints });
    defer dialled.close(io);

    const accepted = try accepting.await(io);
    defer accepted.close(io);
    try std.testing.expectEqual(.direct, accepted.route);
}

test "peers meet over iroh when nothing else is offered" {
    if (!iroh.enabled) {
        return error.SkipZigTest;
    }

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const io = std.testing.io;

    var sender: Transit = try .open(io, arena.allocator(), .sender, @splat(6), null, openIroh(arena.allocator(), .none));
    defer sender.close(io);
    var receiver: Transit = try .open(io, arena.allocator(), .receiver, @splat(6), null, openIroh(arena.allocator(), .none));
    defer receiver.close(io);
    const to_sender: Info = .{ .@"saltus-iroh" = sender.info.@"saltus-iroh".? };

    var accepting = try io.concurrent(Transit.connect, .{ &sender, io, Info{} });
    const dialled = try receiver.connect(io, to_sender);
    const accepted = try accepting.await(io);
    try std.testing.expectEqual(.iroh, accepted.route);

    try accepted.transport.iroh.writer.writeAll("over iroh");
    try accepted.transport.iroh.writer.flush();
    var received: [9]u8 = undefined;
    try dialled.transport.iroh.reader.readSliceAll(&received);
    try std.testing.expectEqualStrings("over iroh", &received);

    var closing = try io.concurrent(Link.close, .{ accepted, io });
    dialled.close(io);
    closing.await(io);
}
