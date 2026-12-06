const std = @import("std");

const bencode = @import("bencode.zig");

const Io = std.Io;
const IpAddress = Io.net.IpAddress;
const Ed25519 = std.crypto.sign.Ed25519;
const Sha1 = std.crypto.hash.Sha1;

pub const Id = [Sha1.digest_length]u8;

const bootstrap_hosts = [_][]const u8{
    "router.bittorrent.com",
    "dht.transmissionbt.com",
    "router.utorrent.com",
    "dht.libtorrent.org",
};
const bootstrap_ports = [_]u16{ 6881, 6881, 6881, 25401 };

const reply_wait: Io.Timeout = .{ .duration = .{
    .raw = .fromMilliseconds(1200),
    .clock = .awake,
} };
const max_rounds = 12;
const per_round = 8;
const closest = 8;
const max_nodes = 512;
const compact_node = Sha1.digest_length + 4 + 2;
const max_packet = 2048;

pub const Item = struct {
    seq: i64,
    value: []const u8,
};

const Node = struct {
    id: Id,
    address: IpAddress,
    queried: bool = false,
    token: ?[]const u8 = null,
};

pub const Client = struct {
    io: Io,
    socket: Io.net.Socket,
    id: Id,

    pub fn open(io: Io) !Client {
        const any: IpAddress = .{ .ip4 = .unspecified(0) };
        const socket = try any.bind(io, .{ .mode = .dgram });

        var id: Id = undefined;
        io.random(&id);
        return .{ .io = io, .socket = socket, .id = id };
    }

    pub fn close(client: *Client) void {
        client.socket.close(client.io);
    }

    pub fn target(public_key: Ed25519.PublicKey) Id {
        var digest: Id = undefined;
        Sha1.hash(&public_key.bytes, &digest, .{});
        return digest;
    }

    // NOTE: the newest item any node holds wins, since an item only ever moves forward.
    pub fn get(client: *Client, arena: std.mem.Allocator, public_key: Ed25519.PublicKey) !?Item {
        var search: Search = .{ .public_key = public_key };
        try client.find(arena, &search);
        return search.item;
    }

    pub fn put(
        client: *Client,
        arena: std.mem.Allocator,
        key_pair: Ed25519.KeyPair,
        seq: i64,
        value: []const u8,
    ) !void {
        var search: Search = .{ .public_key = key_pair.public_key };
        try client.find(arena, &search);

        var signed: [max_packet]u8 = undefined;
        const signature = try key_pair.sign(try signedBytes(&signed, seq, value), null);

        var sent: usize = 0;
        for (try search.nearest(arena)) |index| {
            const node = &search.nodes.items[index];
            const token = node.token orelse continue;
            if (sent == closest) {
                break;
            }

            var packet: [max_packet]u8 = undefined;
            var writer: Io.Writer = .fixed(&packet);
            try writer.print("d1:ad2:id20:{s}1:k32:{s}3:seqi{d}e3:sig64:{s}5:token{d}:{s}1:v{d}:{s}e", .{
                &client.id,
                &key_pair.public_key.bytes,
                seq,
                &signature.toBytes(),
                token.len,
                token,
                value.len,
                value,
            });
            try writer.print("1:q3:put1:t2:{c}{c}1:y1:qe", .{ @as(u8, @intCast(index >> 8)), @as(u8, @truncate(index)) });
            try client.socket.send(client.io, &node.address, writer.buffered());
            sent += 1;
        }

        if (sent == 0) {
            return error.NoDhtNodes;
        }

        var stored: usize = 0;
        var replies: usize = 0;
        while (replies < sent) : (replies += 1) {
            const reply = try client.next(arena) orelse break;
            if (reply.value.get("y")) |kind| {
                if (std.mem.eql(u8, kind.bytes() orelse "", "r")) {
                    stored += 1;
                }
            }
        }

        if (stored == 0) {
            return error.DhtRefused;
        }
    }

    const Reply = struct {
        value: bencode.Value,
        index: usize,
    };

    fn next(client: *Client, arena: std.mem.Allocator) !?Reply {
        while (true) {
            const buffer = try arena.alloc(u8, max_packet);
            const message = client.socket.receiveTimeout(client.io, buffer, reply_wait) catch |err| {
                if (err == error.Timeout) {
                    return null;
                }
                return err;
            };

            const value = bencode.parse(arena, message.data) catch continue;
            const transaction = (value.get("t") orelse continue).bytes() orelse continue;
            if (transaction.len != 2) {
                continue;
            }

            const index = std.mem.readInt(u16, transaction[0..2], .big);
            return .{ .value = value, .index = index };
        }
    }

    fn find(client: *Client, arena: std.mem.Allocator, search: *Search) !void {
        try client.bootstrap(arena, search);

        for (0..max_rounds) |_| {
            var sent: usize = 0;
            for (try search.nearest(arena)) |index| {
                if (sent == per_round) {
                    break;
                }

                const node = &search.nodes.items[index];
                if (node.queried) {
                    continue;
                }

                node.queried = true;
                try client.ask(node, index, search);
                sent += 1;
            }

            if (sent == 0) {
                return;
            }

            var heard: usize = 0;
            while (heard < sent) : (heard += 1) {
                const reply = try client.next(arena) orelse break;
                try search.learn(arena, reply.index, reply.value);
            }
        }
    }

    fn ask(client: *Client, node: *const Node, index: usize, search: *const Search) !void {
        var packet: [128]u8 = undefined;
        var writer: Io.Writer = .fixed(&packet);
        try writer.print("d1:ad2:id20:{s}6:target20:{s}e1:q3:get1:t2:{c}{c}1:y1:qe", .{
            &client.id,
            &search.target(),
            @as(u8, @intCast(index >> 8)),
            @as(u8, @truncate(index)),
        });
        try client.socket.send(client.io, &node.address, writer.buffered());
    }

    fn bootstrap(client: *Client, arena: std.mem.Allocator, search: *Search) !void {
        for (bootstrap_hosts, bootstrap_ports) |name, port| {
            const host: Io.net.HostName = try .init(name);
            var buffer: [16]Io.net.HostName.LookupResult = undefined;
            var queue: Io.Queue(Io.net.HostName.LookupResult) = .init(&buffer);

            host.lookup(client.io, &queue, .{ .port = port, .family = .ip4 }) catch continue;
            while (queue.getOneUncancelable(client.io)) |result| {
                switch (result) {
                    .address => |address| {
                        var id: Id = undefined;
                        client.io.random(&id);
                        try search.add(arena, id, address);
                    },
                    .canonical_name => {},
                }
            } else |_| {}
        }

        if (search.nodes.items.len == 0) {
            return error.NoDhtNodes;
        }
    }
};

const Search = struct {
    public_key: Ed25519.PublicKey,
    nodes: std.ArrayList(Node) = .empty,
    item: ?Item = null,

    fn target(search: *const Search) Id {
        return Client.target(search.public_key);
    }

    fn add(search: *Search, arena: std.mem.Allocator, id: Id, address: IpAddress) !void {
        if (search.nodes.items.len >= max_nodes) {
            return;
        }

        for (search.nodes.items) |node| {
            if (node.address.eql(&address)) {
                return;
            }
        }

        try search.nodes.append(arena, .{ .id = id, .address = address });
    }

    fn nearest(search: *const Search, arena: std.mem.Allocator) ![]usize {
        const order = try arena.alloc(usize, search.nodes.items.len);
        for (order, 0..) |*slot, i| {
            slot.* = i;
        }

        const context: Order = .{ .nodes = search.nodes.items, .target = search.target() };
        std.mem.sortUnstable(usize, order, context, Order.closer);
        return order[0..@min(order.len, 3 * closest)];
    }

    fn learn(search: *Search, arena: std.mem.Allocator, index: usize, reply: bencode.Value) !void {
        if (index >= search.nodes.items.len) {
            return;
        }

        const body = reply.get("r") orelse return;
        if (body.get("token")) |token| {
            search.nodes.items[index].token = token.bytes();
        }

        if (body.get("nodes")) |packed_nodes| {
            const text = packed_nodes.bytes() orelse "";
            var i: usize = 0;
            while (i + compact_node <= text.len) : (i += compact_node) {
                const id = text[i..][0..Sha1.digest_length].*;
                const host = text[i + Sha1.digest_length ..][0..4].*;
                const port = std.mem.readInt(u16, text[i + Sha1.digest_length + 4 ..][0..2], .big);
                if (port == 0) {
                    continue;
                }
                try search.add(arena, id, .{ .ip4 = .{ .bytes = host, .port = port } });
            }
        }

        search.keep(body);
    }

    fn keep(search: *Search, body: bencode.Value) void {
        const key = (body.get("k") orelse return).bytes() orelse return;
        const signature = (body.get("sig") orelse return).bytes() orelse return;
        const value = (body.get("v") orelse return).bytes() orelse return;
        const seq = (body.get("seq") orelse return).number() orelse return;
        if (key.len != Ed25519.PublicKey.encoded_length or signature.len != Ed25519.Signature.encoded_length) {
            return;
        }

        if (!std.mem.eql(u8, key, &search.public_key.bytes)) {
            return;
        }

        if (search.item) |held| {
            if (held.seq >= seq) {
                return;
            }
        }

        var signed: [max_packet]u8 = undefined;
        const message = signedBytes(&signed, seq, value) catch return;
        const proof: Ed25519.Signature = .fromBytes(signature[0..Ed25519.Signature.encoded_length].*);
        proof.verify(message, search.public_key) catch return;

        search.item = .{ .seq = seq, .value = value };
    }
};

const Order = struct {
    nodes: []const Node,
    target: Id,

    fn closer(order: Order, a: usize, b: usize) bool {
        for (order.nodes[a].id, order.nodes[b].id, order.target) |left, right, goal| {
            const near = left ^ goal;
            const far = right ^ goal;
            if (near != far) {
                return near < far;
            }
        }

        return false;
    }
};

// NOTE: BEP 44 signs the item as a fragment of its own bencoding, without a salt.
fn signedBytes(buffer: []u8, seq: i64, value: []const u8) ![]const u8 {
    return std.fmt.bufPrint(buffer, "3:seqi{d}e1:v{d}:{s}", .{ seq, value.len, value });
}

test "an item is signed the way BEP 44 lays it out" {
    var buffer: [64]u8 = undefined;
    try std.testing.expectEqualStrings("3:seqi4e1:v3:abc", try signedBytes(&buffer, 4, "abc"));
}

test "closer nodes sort first" {
    const target: Id = @splat(0);
    var near: Id = @splat(0);
    near[19] = 1;
    var far: Id = @splat(0);
    far[0] = 1;

    const nodes = [_]Node{
        .{ .id = far, .address = .{ .ip4 = .unspecified(1) } },
        .{ .id = near, .address = .{ .ip4 = .unspecified(2) } },
    };
    var order = [_]usize{ 0, 1 };
    std.mem.sortUnstable(usize, &order, Order{ .nodes = &nodes, .target = target }, Order.closer);

    try std.testing.expectEqual(@as(usize, 1), order[0]);
}
