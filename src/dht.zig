const std = @import("std");

const Console = @import("console.zig").Console;
const contacts = @import("contacts.zig");
const Client = @import("dht/client.zig").Client;
const Secret = @import("dht/secret.zig").Secret;
const secret = @import("dht/secret.zig");
const direct = @import("contacts/direct.zig");
const tickets = @import("ticket.zig");
const Meter = @import("transfer/meter.zig").Meter;
const sending = @import("transfer/send.zig");
const iroh = @import("wormhole/iroh.zig");

const Io = std.Io;

pub const isCode = secret.isCode;

// NOTE: a BEP 44 value may hold 1000 bytes.
const max_record = 1000;
const lookups = 5;
const republish_every: Io.Duration = .fromSeconds(30 * 60);
const lookup_pause: Io.Duration = .fromSeconds(2);

pub fn send(
    console: Console,
    arena: std.mem.Allocator,
    use_relays: bool,
    source: sending.Source,
) !void {
    const io = console.io;
    const code = try secret.generate(io, arena);
    try console.say("code: {s}", .{code});

    const derived: Secret = try .derive(io, code);
    const endpoint: *iroh.Endpoint = try .open(arena, use_relays, null);

    var client: Client = try .open(io);
    defer client.close();

    var token: tickets.Token = undefined;
    io.random(&token);

    var record: []const u8 = undefined;
    {
        errdefer endpoint.close();
        const address = try endpoint.address(try arena.alloc(u8, iroh.max_address));
        const ticket = try tickets.encode(arena, address, token);

        record = try derived.seal(io, arena, ticket);
        if (record.len > max_record) {
            return error.RecordTooLarge;
        }

        try publish(io, arena, &client, derived, record);
        try console.say("on the other side: saltus receive {s}", .{code});
    }

    var meter: Meter = try .init(io);
    var results: [2]Finished = undefined;
    var select: Io.Select(Finished) = .init(io, &results);
    defer select.cancelDiscard();

    try select.concurrent(.served, direct.serve, .{ io, arena, endpoint, token, source, &meter });
    try select.concurrent(.kept, keepPublished, .{ io, &client, derived, record });

    switch (try select.await()) {
        .served => |result| try result,
        .kept => |result| try result,
    }

    std.log.info("sent", .{});
}

const Finished = union(enum) {
    served: anyerror!void,
    kept: anyerror!void,
};

fn publish(io: Io, arena: std.mem.Allocator, client: *Client, derived: Secret, record: []const u8) !void {
    const seq = Io.Timestamp.now(io, .real).toSeconds();
    try client.put(arena, derived.key_pair, seq, record);
}

// NOTE: nodes forget an item after about two hours, so a sender that waits longer puts it back.
fn keepPublished(io: Io, client: *Client, derived: Secret, record: []const u8) !void {
    while (true) {
        try io.sleep(republish_every, .awake);

        var scratch: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
        defer scratch.deinit();

        publish(io, scratch.allocator(), client, derived, record) catch |err| {
            std.log.warn("could not publish the code again: {t}", .{err});
        };
    }
}

pub fn receive(
    console: Console,
    arena: std.mem.Allocator,
    use_relays: bool,
    code: []const u8,
    options: contacts.Accepting,
) !void {
    const io = console.io;
    const lowered = try std.ascii.allocLowerString(arena, code);
    const derived: Secret = try .derive(io, lowered);

    try console.say("looking for the sender on the DHT", .{});

    var client: Client = try .open(io);
    defer client.close();

    for (0..lookups) |attempt| {
        if (attempt != 0) {
            try io.sleep(lookup_pause, .awake);
        }

        const item = try client.get(arena, derived.key_pair.public_key) orelse continue;
        const ticket = try derived.open(arena, item.value);
        return tickets.receive(console, arena, use_relays, ticket, options);
    }

    return error.NobodyPublishing;
}
