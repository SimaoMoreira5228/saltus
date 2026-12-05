const std = @import("std");

const bale = @import("bale");

const Channel = @import("../transfer/channel.zig").Channel;
const chunks = @import("../transfer/chunks.zig");
const messages = @import("../transfer/message.zig");
const Meter = @import("../transfer/meter.zig").Meter;
const sending = @import("../transfer/send.zig");
const iroh = @import("../wormhole/iroh.zig");
const keys = @import("../wormhole/keys.zig");
const sessions = @import("../wormhole/session.zig");
const transit = @import("../wormhole/transit.zig");
const books = @import("book.zig");
const tickets = @import("../ticket.zig");

const Io = std.Io;
const Message = messages.Message;

const max_offer = 256 * 1024;
const accepted = "ok";
const declined = "no";

// SECURITY: iroh has proved that the far end holds `contact.id`, so the channel key sent over it
// reaches that contact only; records then stay the same as over any other transport.
pub fn send(
    io: Io,
    arena: std.mem.Allocator,
    endpoint: *iroh.Endpoint,
    contact: books.Contact,
    source: sending.Source,
    meter: *Meter,
) !void {
    var key: keys.Key = undefined;
    io.random(&key);

    dial(arena, endpoint, contact, &key) catch |err| {
        endpoint.close();
        return err;
    };
    const channel = try open(io, arena, endpoint, key, .sender);
    defer channel.close();

    try deliver(arena, channel, source, contact.name, .content_defined, meter);
}

// SECURITY: the token is all a ticket asks for; whoever shows it first is the one who is served.
pub fn serve(
    io: Io,
    arena: std.mem.Allocator,
    endpoint: *iroh.Endpoint,
    token: tickets.Token,
    source: sending.Source,
    meter: *Meter,
) !void {
    var key: keys.Key = undefined;
    admit(endpoint, token, &key) catch |err| {
        endpoint.close();
        return err;
    };
    const channel = try open(io, arena, endpoint, key, .sender);
    defer channel.close();

    try deliver(arena, channel, source, "the other side", .fixed, meter);
}

fn admit(endpoint: *iroh.Endpoint, token: tickets.Token, key: *keys.Key) !void {
    try endpoint.accept(&token);
    try endpoint.reader.readSliceAll(key);
}

pub fn redeem(
    io: Io,
    arena: std.mem.Allocator,
    endpoint: *iroh.Endpoint,
    ticket: tickets.Ticket,
) !Offered {
    var key: keys.Key = undefined;
    io.random(&key);

    present(endpoint, ticket, &key) catch |err| {
        endpoint.close();
        return err;
    };
    const channel = try open(io, arena, endpoint, key, .receiver);
    errdefer channel.close();

    return .{ .sender = null, .offer = try readOffer(arena, channel), .channel = channel };
}

fn present(endpoint: *iroh.Endpoint, ticket: tickets.Ticket, key: *const keys.Key) !void {
    try endpoint.connect(ticket.address);
    try endpoint.writer.writeAll(&ticket.token);
    try endpoint.writer.writeAll(key);
    try endpoint.writer.flush();
}

fn deliver(
    arena: std.mem.Allocator,
    channel: *Channel,
    source: sending.Source,
    receiver: []const u8,
    chunking: chunks.Chunking,
    meter: *Meter,
) !void {
    var inputs: []bale.bale_input = &.{};
    const offer: sessions.Offer = switch (source) {
        .stdin => return error.UnsupportedStream,
        .text => |text| .{ .message = text },
        .entries => |entries| offer: {
            inputs = try arena.alloc(bale.bale_input, entries.len);
            const names = try arena.alloc([]const u8, entries.len);
            for (inputs, names, entries) |*input, *name, entry| {
                input.* = .{ .path = entry.path.ptr, .name = entry.name.ptr };
                name.* = entry.name;
            }
            break :offer .{ .bale = try chunks.list(inputs, names) };
        },
    };

    const json = try std.json.Stringify.valueAlloc(arena, offer, .{
        .emit_null_optional_fields = false,
    });
    try messages.send(&channel.outgoing, .offer, &.{json});

    std.log.info("waiting for {f} to accept", .{sessions.printable(receiver)});
    const reply: Message = try .receive(&channel.incoming);
    var answer: [accepted.len]u8 = undefined;
    if (reply.kind != .answer) {
        return error.InvalidMessage;
    }
    if (!std.mem.eql(u8, try reply.read(&channel.incoming, &answer), accepted)) {
        return error.Rejected;
    }

    if (inputs.len != 0) {
        try chunks.send(arena, channel, inputs, chunking, meter);
    }
}

fn dial(
    arena: std.mem.Allocator,
    endpoint: *iroh.Endpoint,
    contact: books.Contact,
    key: *const keys.Key,
) !void {
    const address = try std.fmt.allocPrint(
        arena,
        "{{\"id\":\"{s}\",\"addrs\":[]}}",
        .{contact.id},
    );
    try endpoint.connect(address);
    try endpoint.writer.writeAll(key);
    try endpoint.writer.flush();
}

pub const Offered = struct {
    // NOTE: null for a ticket, which says nothing about who made it.
    sender: ?[]const u8,
    offer: sessions.Offer,
    channel: *Channel,
    accept_up_to: ?u64 = null,

    pub fn permitted(offered: *const Offered) bool {
        const limit = offered.accept_up_to orelse return false;
        if (offered.offer.bale) |files| {
            return files.bytes <= limit;
        }

        const message = offered.offer.message orelse return false;
        return message.len <= limit;
    }

    pub fn answer(offered: *const Offered, take: bool) !void {
        const reply = if (take) accepted else declined;
        try messages.send(&offered.channel.outgoing, .answer, &.{reply});
    }
};

// NOTE: only `endpoint.cancel` ends the wait early. On an error the endpoint is still the caller's.
pub fn await(
    io: Io,
    arena: std.mem.Allocator,
    endpoint: *iroh.Endpoint,
    config: []const u8,
) anyerror!Offered {
    const contact = while (true) {
        try endpoint.accept("");

        // SECURITY: a stranger who learned this key gets nothing read or written. The book is read
        // only now, so a contact revoked while this waited is already gone.
        const book: books.Book = try .load(io, arena, config);
        const id = std.fmt.bytesToHex(try endpoint.remote(), .lower);
        if (book.identified(&id)) |known| {
            break book.contacts.items[known];
        }
        std.log.debug("refused a stranger: {s}", .{&id});
    };

    var key: keys.Key = undefined;
    try endpoint.reader.readSliceAll(&key);
    const channel = try open(io, arena, endpoint, key, .receiver);

    return .{
        .sender = contact.name,
        .offer = try readOffer(arena, channel),
        .channel = channel,
        .accept_up_to = contact.accept_up_to,
    };
}

fn readOffer(arena: std.mem.Allocator, channel: *Channel) !sessions.Offer {
    const message: Message = try .receive(&channel.incoming);
    if (message.kind != .offer or message.length > max_offer) {
        return error.InvalidMessage;
    }
    const json = try message.read(&channel.incoming, try arena.alloc(u8, @intCast(message.length)));

    return std.json.parseFromSliceLeaky(sessions.Offer, arena, json, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    });
}

fn open(
    io: Io,
    arena: std.mem.Allocator,
    endpoint: *iroh.Endpoint,
    key: keys.Key,
    role: transit.Role,
) !*Channel {
    return .open(io, arena, key, .{
        .transport = .{ .iroh = endpoint },
        .route = if (endpoint.relayed()) .iroh_relay else .iroh,
    }, role);
}
