const std = @import("std");

const Console = @import("console.zig").Console;
const contacts = @import("contacts.zig");
const direct = @import("contacts/direct.zig");
const qr_code = @import("qr_code.zig");
const Meter = @import("transfer/meter.zig").Meter;
const sending = @import("transfer/send.zig");
const iroh = @import("wormhole/iroh.zig");

const Io = std.Io;
const IpAddress = Io.net.IpAddress;
const base64 = std.base64.url_safe_no_pad;

pub const prefix = "saltus1";
pub const token_length = 16;
pub const Token = [token_length]u8;

const key_length = 32;

const Tag = enum(u8) {
    ip4 = 0,
    ip6 = 1,
    relay = 2,
    _,
};

// NOTE: mirrors the JSON iroh uses for an address.
const Address = struct {
    id: []const u8,
    addrs: []const Hint,

    const Hint = struct {
        Ip: ?[]const u8 = null,
        Relay: ?[]const u8 = null,
    };
};

pub const Ticket = struct {
    address: []const u8,
    token: Token,
};

pub fn send(
    console: Console,
    arena: std.mem.Allocator,
    use_relays: bool,
    source: sending.Source,
) !void {
    const io = console.io;
    const endpoint: *iroh.Endpoint = try .open(arena, use_relays, null);

    var token: Token = undefined;
    io.random(&token);
    {
        errdefer endpoint.close();
        const address = try endpoint.address(try arena.alloc(u8, iroh.max_address));
        const ticket = try encode(arena, address, token);

        try qr_code.print(io, console.output, try arena.dupeSentinel(u8, ticket, 0));
        try console.say("ticket: {s}", .{ticket});
        try console.say("on the other side: saltus receive <ticket>", .{});
    }

    var meter: Meter = try .init(io);
    try direct.serve(io, arena, endpoint, token, source, &meter);
    std.log.info("sent", .{});
}

pub fn receive(
    console: Console,
    arena: std.mem.Allocator,
    use_relays: bool,
    text: []const u8,
    options: contacts.Accepting,
) !void {
    const ticket = try decode(arena, text);
    const endpoint: *iroh.Endpoint = try .open(arena, use_relays, null);
    const offered = try direct.redeem(console.io, arena, endpoint, ticket);
    try contacts.receive(console, arena, offered, options);
}

// SECURITY: whoever holds a ticket can take what it offers, as the token in it is all that is asked.
pub fn encode(arena: std.mem.Allocator, address_json: []const u8, token: Token) ![]const u8 {
    const address = try std.json.parseFromSliceLeaky(Address, arena, address_json, .{
        .ignore_unknown_fields = true,
    });

    var bytes: Io.Writer.Allocating = .init(arena);
    const writer = &bytes.writer;

    var key: [key_length]u8 = undefined;
    if (address.id.len != 2 * key_length) {
        return error.InvalidTicket;
    }
    _ = try std.fmt.hexToBytes(&key, address.id);
    try writer.writeAll(&key);
    try writer.writeAll(&token);

    for (address.addrs) |hint| {
        if (hint.Relay) |url| {
            const length = std.math.cast(u8, url.len) orelse continue;
            try writer.writeByte(@backingInt(Tag.relay));
            try writer.writeByte(length);
            try writer.writeAll(url);
        }

        const text = hint.Ip orelse continue;
        switch (try IpAddress.parseLiteral(text)) {
            .ip4 => |ip4| {
                try writer.writeByte(@backingInt(Tag.ip4));
                try writer.writeAll(&ip4.bytes);
                try writer.writeInt(u16, ip4.port, .big);
            },
            .ip6 => |ip6| {
                try writer.writeByte(@backingInt(Tag.ip6));
                try writer.writeAll(&ip6.bytes);
                try writer.writeInt(u16, ip6.port, .big);
            },
        }
    }

    const text = try arena.alloc(u8, prefix.len + base64.Encoder.calcSize(bytes.written().len));
    @memcpy(text[0..prefix.len], prefix);
    _ = base64.Encoder.encode(text[prefix.len..], bytes.written());
    return text;
}

pub fn decode(arena: std.mem.Allocator, text: []const u8) !Ticket {
    if (!std.mem.startsWith(u8, text, prefix)) {
        return error.InvalidTicket;
    }

    const encoded = text[prefix.len..];
    const size = base64.Decoder.calcSizeForSlice(encoded) catch return error.InvalidTicket;
    const bytes = try arena.alloc(u8, size);
    base64.Decoder.decode(bytes, encoded) catch return error.InvalidTicket;

    return parse(arena, bytes) catch |err| {
        return if (err == error.OutOfMemory) err else error.InvalidTicket;
    };
}

fn parse(arena: std.mem.Allocator, bytes: []const u8) !Ticket {
    var reader: Io.Reader = .fixed(bytes);
    const key = try reader.takeArray(key_length);
    const token = (try reader.takeArray(token_length)).*;

    var hints: std.ArrayList(Address.Hint) = .empty;
    while (reader.seek < reader.end) {
        const tag: Tag = @fromBackingInt(@intCast(try reader.takeByte()));
        switch (tag) {
            .ip4 => {
                const host = (try reader.takeArray(4)).*;
                const port = try reader.takeInt(u16, .big);
                const address: IpAddress = .{ .ip4 = .{ .bytes = host, .port = port } };
                try hints.append(arena, .{ .Ip = try std.fmt.allocPrint(arena, "{f}", .{address}) });
            },
            .ip6 => {
                const host = (try reader.takeArray(16)).*;
                const port = try reader.takeInt(u16, .big);
                const address: IpAddress = .{ .ip6 = .{ .bytes = host, .port = port } };
                try hints.append(arena, .{ .Ip = try std.fmt.allocPrint(arena, "{f}", .{address}) });
            },
            .relay => {
                const url = try reader.take(try reader.takeByte());
                try hints.append(arena, .{ .Relay = url });
            },
            _ => return error.InvalidTicket,
        }
    }

    const address: Address = .{
        .id = try std.fmt.allocPrint(arena, "{x}", .{key}),
        .addrs = hints.items,
    };
    return .{
        .address = try std.json.Stringify.valueAlloc(arena, address, .{
            .emit_null_optional_fields = false,
        }),
        .token = token,
    };
}

test "a ticket carries the address it was made from and refuses damage" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const id: [2 * key_length]u8 = @splat('a');
    const address = "{\"id\":\"" ++ id ++ "\",\"addrs\":[" ++
        "{\"Relay\":\"https://relay.example./\"}," ++
        "{\"Ip\":\"192.168.1.20:41641\"}," ++
        "{\"Ip\":\"[2001:db8::1]:443\"}]}";
    const text = try encode(allocator, address, @splat(9));
    const decoded = try decode(allocator, text);

    try std.testing.expectEqualStrings(address, decoded.address);
    try std.testing.expectEqual(@as(Token, @splat(9)), decoded.token);
    try std.testing.expectError(error.InvalidTicket, decode(allocator, text[0 .. text.len - 3]));
    try std.testing.expectError(error.InvalidTicket, decode(allocator, "7-guitarist-revenge"));
}
