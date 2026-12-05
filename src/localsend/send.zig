const std = @import("std");

const Meter = @import("../transfer/meter.zig").Meter;
const Client = @import("client.zig").Client;
const discovery = @import("discovery.zig");
const protocol = @import("protocol.zig");
const tls = @import("tls.zig");

const Io = std.Io;

const search_time: Io.Duration = .fromSeconds(10);
const max_files = 10_000;

pub const Content = union(enum) {
    text: []const u8,
    paths: []const []const u8,
};

const Item = struct {
    name: []const u8,
    path: []const u8,
    size: u64,
};

pub fn run(
    io: Io,
    arena: std.mem.Allocator,
    alias: []const u8,
    target: []const u8,
    content: Content,
    pin: ?[]const u8,
    meter: *Meter,
) !void {
    const identity = try arena.create(tls.Identity);
    try identity.generate();
    defer identity.deinit();

    const client = try connectTo(io, arena, identity, alias, target);
    std.log.info("waiting for the other side to accept", .{});
    var proposal: Proposal = try .make(io, arena, client, alias, content, pin);
    defer proposal.close();
    try proposal.upload(meter);
}

pub const Proposal = struct {
    io: Io,
    arena: std.mem.Allocator,
    client: Client,
    content: Content,
    items: []const Item,
    total: u64,
    accepted: ?protocol.PrepareResponse,

    // NOTE: takes ownership of `client`, and returns once the other side has answered.
    pub fn make(
        io: Io,
        arena: std.mem.Allocator,
        client: Client,
        alias: []const u8,
        content: Content,
        pin: ?[]const u8,
    ) !Proposal {
        var proposal: Proposal = .{
            .io = io,
            .arena = arena,
            .client = client,
            .content = content,
            .items = switch (content) {
                .text => |text| try textItem(arena, text),
                .paths => |paths| try collect(io, arena, paths),
            },
            .total = 0,
            .accepted = null,
        };
        errdefer proposal.close();

        var request: protocol.PrepareRequest = .{
            .info = .ours(alias, &client.identity.fingerprint, protocol.port),
            .files = .{},
        };
        for (proposal.items, 0..) |item, i| {
            const id = try std.fmt.allocPrint(arena, "{d}", .{i});
            try request.files.map.put(arena, id, .{
                .id = id,
                .fileName = item.name,
                .size = item.size,
                .fileType = if (content == .text) "text/plain" else "application/octet-stream",
                .preview = if (content == .text) content.text else null,
            });
            proposal.total += item.size;
        }

        const body = try protocol.stringify(arena, request);
        const route = if (pin) |code|
            try protocol.withPin(arena, protocol.prepare_route, code)
        else
            protocol.prepare_route;
        const reply = try proposal.client.post(route, body);
        switch (reply.status) {
            .ok => proposal.accepted = try protocol.parse(
                protocol.PrepareResponse,
                arena,
                reply.body,
            ),
            .no_content => {},
            .forbidden => return error.Rejected,
            .unauthorized => return if (pin == null) error.PinRequired else error.WrongPin,
            .too_many_requests => return error.TooManyAttempts,
            .conflict => return error.PeerBusy,
            else => return error.PeerFailed,
        }

        return proposal;
    }

    pub fn close(proposal: *Proposal) void {
        proposal.client.close();
    }

    // NOTE: tells the other side that an accepted offer is not going to be sent.
    pub fn withdraw(proposal: *Proposal) void {
        const accepted = proposal.accepted orelse return;
        cancel(&proposal.client, proposal.arena, accepted.sessionId);
    }

    pub fn upload(proposal: *Proposal, meter: *Meter) !void {
        const accepted = proposal.accepted orelse return;
        errdefer proposal.withdraw();

        meter.begin("sending", proposal.total, null);
        errdefer meter.end();
        var sent: u64 = 0;
        for (proposal.items, 0..) |item, i| {
            var id_buffer: [20]u8 = undefined;
            const id = std.fmt.bufPrint(&id_buffer, "{d}", .{i}) catch unreachable;
            const token = accepted.files.map.get(id) orelse continue;
            const route = try std.fmt.allocPrint(
                proposal.arena,
                protocol.upload_route ++ "?sessionId={s}&fileId={s}&token={s}",
                .{ accepted.sessionId, id, token },
            );

            const writer = try proposal.client.begin(route, item.size);
            if (proposal.content == .text) {
                try writer.writeAll(proposal.content.text);
            } else {
                try copy(proposal.io, item, writer, sent, meter);
            }
            const done = try proposal.client.finish();
            if (done.status != .ok and done.status != .no_content) {
                return error.PeerFailed;
            }

            sent += item.size;
            meter.update(sent);
        }
        meter.end();
    }
};

fn connectTo(
    io: Io,
    arena: std.mem.Allocator,
    identity: *tls.Identity,
    alias: []const u8,
    target: []const u8,
) !Client {
    if (Io.net.IpAddress.parseLiteral(target)) |literal| {
        var address = literal;
        if (address.getPort() == 0) {
            address.setPort(protocol.port);
        }
        return .init(io, arena, identity, address, null);
    } else |_| {}

    const devices = try discovery.find(io, arena, identity, .{
        .alias = alias,
        .wanted = target,
        .duration = search_time,
    });
    for (devices) |device| {
        if (std.ascii.eqlIgnoreCase(device.alias, target)) {
            return .init(io, arena, identity, device.address, device.fingerprint);
        }
    }

    return error.DeviceNotFound;
}

fn cancel(client: *Client, arena: std.mem.Allocator, session: []const u8) void {
    client.close();
    const route = std.fmt.allocPrint(
        arena,
        protocol.cancel_route ++ "?sessionId={s}",
        .{session},
    ) catch return;
    _ = client.post(route, "") catch |err| {
        std.log.debug("could not cancel: {t}", .{err});
    };
}

fn copy(io: Io, item: Item, writer: *Io.Writer, before: u64, meter: *Meter) !void {
    const file = try Io.Dir.cwd().openFile(io, item.path, .{});
    defer file.close(io);
    var reader = file.reader(io, &.{});

    var remaining = item.size;
    while (remaining != 0) {
        const free = try writer.writableSliceGreedy(1);
        const chunk = free[0..@intCast(@min(free.len, remaining))];
        try reader.interface.readSliceAll(chunk);
        writer.advance(chunk.len);

        remaining -= chunk.len;
        meter.update(before + item.size - remaining);
    }
}

fn textItem(arena: std.mem.Allocator, text: []const u8) ![]const Item {
    return arena.dupe(Item, &.{.{
        .name = "message.txt",
        .path = "",
        .size = text.len,
    }});
}

fn collect(io: Io, arena: std.mem.Allocator, paths: []const []const u8) ![]const Item {
    var items: std.ArrayList(Item) = .empty;
    for (paths) |path| {
        const real_path = try Io.Dir.cwd().realPathFileAlloc(io, path, arena);
        const stat = try Io.Dir.cwd().statFile(io, real_path, .{});
        const name = std.fs.path.basename(real_path);

        switch (stat.kind) {
            .file => try items.append(arena, .{ .name = name, .path = real_path, .size = stat.size }),
            .directory => try collectDirectory(io, arena, real_path, name, &items),
            else => return error.UnsupportedSource,
        }
        if (items.items.len > max_files) {
            return error.TooManyPaths;
        }
    }

    return items.items;
}

fn collectDirectory(
    io: Io,
    arena: std.mem.Allocator,
    path: []const u8,
    name: []const u8,
    items: *std.ArrayList(Item),
) !void {
    var directory = try Io.Dir.cwd().openDir(io, path, .{ .iterate = true });
    defer directory.close(io);
    var walker = try directory.walk(arena);
    defer walker.deinit();

    while (try walker.next(io)) |entry| {
        if (entry.kind == .directory) {
            continue;
        }
        if (entry.kind != .file) {
            std.log.warn("skipped {s}: not a regular file", .{entry.path});
            continue;
        }

        const wire_name = try std.fs.path.join(arena, &.{ name, entry.path });
        std.mem.replaceScalar(u8, wire_name, std.fs.path.sep, '/');
        const stat = try entry.dir.statFile(io, entry.basename, .{});
        try items.append(arena, .{
            .name = wire_name,
            .path = try std.fs.path.join(arena, &.{ path, entry.path }),
            .size = stat.size,
        });
        if (items.items.len > max_files) {
            return error.TooManyPaths;
        }
    }
}
