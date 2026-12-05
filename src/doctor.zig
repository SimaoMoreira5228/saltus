const std = @import("std");

const Console = @import("console.zig").Console;
const books = @import("contacts/book.zig");
const discovery = @import("localsend/discovery.zig");
const protocol = @import("localsend/protocol.zig");
const interfaces = @import("wormhole/interfaces.zig");
const iroh = @import("wormhole/iroh.zig");
const mailboxes = @import("wormhole/mailbox.zig");
const sessions = @import("wormhole/session.zig");
const transit = @import("wormhole/transit.zig");

const Io = std.Io;

const patience: Io.Duration = .fromSeconds(10);

pub const Servers = struct {
    mailbox: []const u8,
    relay: ?[]const u8,
    config: []const u8,
};

pub fn run(console: Console, arena: std.mem.Allocator, servers: Servers) !void {
    const io = console.io;
    const relay = if (servers.relay) |text| try transit.Endpoint.parse(text) else null;

    try listAddresses(console, arena);
    try checkNearby(console);

    if (within(io, reachMailbox, .{ io, arena, servers.mailbox })) {
        try console.say("mailbox        reached {s}", .{servers.mailbox});
    } else |err| {
        try console.say("mailbox        cannot reach {s}: {t}", .{ servers.mailbox, err });
    }

    if (relay) |endpoint| {
        if (within(io, reachRelay, .{ io, endpoint })) {
            try console.say("transit relay  reached {s}", .{servers.relay.?});
        } else |err| {
            try console.say("transit relay  cannot reach {s}: {t}", .{ servers.relay.?, err });
        }
    } else {
        try console.say("transit relay  off", .{});
    }

    try checkIroh(console, arena, transit.usesPublicRelays(relay));

    const book: books.Book = try .load(io, arena, servers.config);
    try console.say("contacts       {d}, kept in {s}", .{ book.contacts.items.len, servers.config });
}

fn listAddresses(console: Console, arena: std.mem.Allocator) !void {
    var buffer: [interfaces.max_addresses]interfaces.Address = undefined;
    const addresses = interfaces.collect(&buffer);
    if (addresses.len == 0) {
        try console.say("addresses      none besides loopback", .{});
        return;
    }

    for (addresses, 0..) |address, i| {
        const label = if (i == 0) "addresses" else "";
        try console.say("{s:<15}{s}", .{ label, try transit.hostname(arena, address) });
    }
}

fn checkNearby(console: Console) !void {
    if (discovery.available()) {
        try console.say("discovery      multicast works", .{});
    } else {
        try console.say("discovery      no multicast; use saltus send --to <ip>", .{});
    }

    const any: Io.net.IpAddress = .{ .ip4 = .unspecified(protocol.port) };
    if (any.listen(console.io, .{})) |listening| {
        var server = listening;
        server.deinit(console.io);
        try console.say("port {d}     free", .{protocol.port});
    } else |err| {
        try console.say("port {d}     cannot listen: {t}", .{ protocol.port, err });
    }
}

fn checkIroh(console: Console, arena: std.mem.Allocator, use_relays: bool) !void {
    if (!iroh.enabled) {
        try console.say("iroh           not in this build", .{});
        return;
    }

    const endpoint = iroh.Endpoint.open(arena, use_relays, null) catch |err| {
        try console.say("iroh           cannot start: {t}", .{err});
        return;
    };
    defer endpoint.close();

    if (!use_relays) {
        try console.say("iroh           ready, relays off", .{});
        return;
    }

    const address = try endpoint.address(try arena.alloc(u8, iroh.max_address));
    if (std.mem.indexOf(u8, address, "\"Relay\"") != null) {
        try console.say("iroh           ready, relay reached", .{});
    } else {
        try console.say("iroh           no relay reached; direct connections only", .{});
    }
}

fn reachMailbox(io: Io, arena: std.mem.Allocator, url: []const u8) anyerror!void {
    var mailbox: mailboxes.Mailbox = undefined;
    try mailbox.connect(io, arena, url, sessions.app_id);
    mailbox.close(.happy);
}

fn reachRelay(io: Io, endpoint: transit.Endpoint) anyerror!void {
    const host: Io.net.HostName = try .init(endpoint.host);
    const stream = try host.connect(io, endpoint.port, .{ .mode = .stream });
    stream.close(io);
}

const Reached = union(enum) {
    done: anyerror!void,
    late: Io.Cancelable!void,
};

// NOTE: a firewall that drops packets would otherwise leave a check waiting for minutes.
fn within(io: Io, function: anytype, args: std.meta.ArgsTuple(@TypeOf(function))) !void {
    var results: [2]Reached = undefined;
    var select: Io.Select(Reached) = .init(io, &results);
    defer select.cancelDiscard();

    try select.concurrent(.done, function, args);
    try select.concurrent(.late, Io.sleep, .{ io, patience, .awake });

    switch (try select.await()) {
        .done => |result| try result,
        .late => return error.Timeout,
    }
}
