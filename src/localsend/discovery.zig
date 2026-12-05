const std = @import("std");

const interfaces = @import("../wormhole/interfaces.zig");
const protocol = @import("protocol.zig");
const server_module = @import("server.zig");
const sweep = @import("sweep.zig");
const tls = @import("tls.zig");

const Io = std.Io;
const IpAddress = Io.net.IpAddress;

extern fn saltus_multicast_open(
    group: *const [4]u8,
    port: u16,
    interface_list: [*]const [4]u8,
    count: usize,
) isize;
extern fn saltus_multicast_send(
    handle: isize,
    group: *const [4]u8,
    port: u16,
    interface_address: *const [4]u8,
    data: [*]const u8,
    length: usize,
) c_int;
extern fn saltus_multicast_receive(
    handle: isize,
    buffer: [*]u8,
    capacity: usize,
    sender: *[4]u8,
    timeout_ms: c_int,
) c_int;
extern fn saltus_multicast_close(handle: isize) void;

const poll_milliseconds = 100;
const multicast_patience: Io.Duration = .fromSeconds(2);
const wanted_patience: Io.Duration = .fromSeconds(4);
const quick_announcements = 4;
const quick_interval: Io.Duration = .fromMilliseconds(700);
const steady_interval: Io.Duration = .fromSeconds(3);

pub const Found = struct {
    alias: []const u8,
    model: []const u8,
    address: IpAddress,
    fingerprint: tls.Fingerprint,
};

pub fn available() bool {
    var multicast = Multicast.open() catch return false;
    multicast.close();
    return true;
}

const Multicast = struct {
    handle: isize,
    buffer: [interfaces.max_addresses][4]u8,
    count: usize,

    fn open() !Multicast {
        var multicast: Multicast = .{
            .handle = undefined,
            .buffer = undefined,
            .count = 0,
        };

        var addresses: [interfaces.max_addresses]interfaces.Address = undefined;
        for (interfaces.collect(&addresses)) |address| {
            if (address == .ip4) {
                multicast.buffer[multicast.count] = address.ip4;
                multicast.count += 1;
            }
        }
        if (multicast.count == 0) {
            multicast.buffer[0] = .{ 127, 0, 0, 1 };
            multicast.count = 1;
        }

        multicast.handle = saltus_multicast_open(
            &protocol.multicast_group,
            protocol.port,
            &multicast.buffer,
            multicast.count,
        );
        if (multicast.handle < 0) {
            return error.MulticastUnavailable;
        }
        return multicast;
    }

    fn close(multicast: *Multicast) void {
        saltus_multicast_close(multicast.handle);
    }

    fn send(multicast: *const Multicast, message: []const u8) void {
        for (multicast.buffer[0..multicast.count]) |*address| {
            const status = saltus_multicast_send(
                multicast.handle,
                &protocol.multicast_group,
                protocol.port,
                address,
                message.ptr,
                message.len,
            );
            if (status != 0) {
                std.log.debug("could not announce on one interface", .{});
            }
        }
    }
};

// NOTE: `devices` is only appended to under `mutex`, by the multicast and the register paths.
const Collector = struct {
    io: Io,
    arena: std.mem.Allocator,
    own_fingerprint: *const tls.Fingerprint,
    own_reply: []const u8,
    mutex: Io.Mutex = .init,
    devices: std.ArrayList(Found) = .empty,

    pub fn add(collector: *Collector, device: protocol.Device, from: IpAddress) !void {
        const https = std.mem.eql(u8, device.protocol orelse "https", "https");
        if (!https or device.fingerprint.len != @sizeOf(tls.Fingerprint)) {
            return;
        }
        if (std.ascii.eqlIgnoreCase(device.fingerprint, collector.own_fingerprint)) {
            return;
        }

        try collector.mutex.lock(collector.io);
        defer collector.mutex.unlock(collector.io);

        for (collector.devices.items) |known| {
            if (std.ascii.eqlIgnoreCase(&known.fingerprint, device.fingerprint)) {
                return;
            }
        }

        var address = from;
        address.setPort(device.port orelse protocol.port);
        try collector.devices.append(collector.arena, .{
            .alias = try collector.arena.dupe(u8, device.alias),
            .model = try collector.arena.dupe(u8, device.deviceModel orelse ""),
            .address = address,
            .fingerprint = device.fingerprint[0..@sizeOf(tls.Fingerprint)].*,
        });
    }

    pub fn handle(collector: *Collector, exchange: *server_module.Exchange) !void {
        const target = exchange.request.head.target;
        if (!std.mem.startsWith(u8, target, protocol.register_route)) {
            return exchange.reply(.not_found, "{}");
        }

        var buffer: [4096]u8 = undefined;
        const body = exchange.request.readerExpectContinue(&buffer) catch return;
        const json = body.allocRemaining(collector.arena, .limited(16 * 1024)) catch return;
        const device = protocol.parse(protocol.Device, collector.arena, json) catch {
            return exchange.reply(.bad_request, "{}");
        };

        try collector.add(device, exchange.address);
        try exchange.reply(.ok, collector.own_reply);
    }
};

// NOTE: LocalSend answers an announcement by registering over HTTPS, so a server has to run.
// `search` points into itself and must not move between `open` and `close`.
pub const Search = struct {
    server: server_module.Server,
    serving: ?Io.Future(Io.Cancelable!void),
    multicast: ?Multicast,
    opened: Io.Timestamp,
    swept: bool,
    identity: *tls.Identity,
    collector: Collector,
    announcement: []const u8,
    announced: ?Io.Timestamp,
    announcements: u32,

    pub fn open(
        search: *Search,
        io: Io,
        arena: std.mem.Allocator,
        identity: *tls.Identity,
        alias: []const u8,
    ) !void {
        search.server = try .listen(io, arena, identity, 0);
        errdefer search.server.deinit();

        var device: protocol.Device = .ours(alias, &identity.fingerprint, search.server.port());
        search.collector = .{
            .io = io,
            .arena = arena,
            .own_fingerprint = &identity.fingerprint,
            .own_reply = try protocol.stringify(arena, device),
        };
        device.announce = true;
        search.announcement = try protocol.stringify(arena, device);

        search.multicast = Multicast.open() catch |err| none: {
            std.log.debug("no multicast: {t}", .{err});
            break :none null;
        };
        errdefer if (search.multicast) |*multicast| {
            multicast.close();
        };

        search.identity = identity;
        search.opened = .now(io, .awake);
        search.swept = false;
        search.serving = null;
        search.announced = null;
        search.announcements = 0;
        try search.@"resume"();
    }

    pub fn close(search: *Search) void {
        search.pause();
        if (search.multicast) |*multicast| {
            multicast.close();
        }
        search.server.deinit();
    }

    // SECURITY: nothing else may use TLS while the server runs, as mbedTLS has no threading.
    pub fn pause(search: *Search) void {
        if (search.serving) |*serving| {
            serving.cancel(search.collector.io) catch {};
            search.serving = null;
        }
    }

    pub fn @"resume"(search: *Search) !void {
        search.serving = try search.collector.io.concurrent(
            serveForever,
            .{ &search.server, &search.collector },
        );
    }

    // NOTE: waits a short while for one datagram, so callers loop on this.
    pub fn step(search: *Search) !void {
        const io = search.collector.io;
        const quiet = search.multicast == null or
            search.opened.untilNow(io, .awake).nanoseconds >= multicast_patience.nanoseconds;
        if (quiet and !search.swept and try search.at(0) == null) {
            try search.sweepOnce();
        }

        const multicast = if (search.multicast) |*joined| joined else {
            return io.sleep(.fromMilliseconds(poll_milliseconds), .awake);
        };

        const interval = if (search.announcements < quick_announcements)
            quick_interval
        else
            steady_interval;
        const due = if (search.announced) |last|
            last.untilNow(io, .awake).nanoseconds >= interval.nanoseconds
        else
            true;
        if (due) {
            multicast.send(search.announcement);
            search.announced = .now(io, .awake);
            search.announcements +|= 1;
        }

        try receiveOne(multicast, &search.collector);
    }

    fn sweepOnce(search: *Search) !void {
        const collector = &search.collector;
        search.swept = true;

        search.pause();
        try sweep.run(collector.io, collector.arena, search.identity, collector);
        try search.@"resume"();
    }

    pub fn at(search: *Search, index: usize) !?Found {
        const collector = &search.collector;
        try collector.mutex.lock(collector.io);
        defer collector.mutex.unlock(collector.io);

        if (index >= collector.devices.items.len) {
            return null;
        }
        return collector.devices.items[index];
    }
};

pub const Options = struct {
    alias: []const u8,
    wanted: ?[]const u8 = null,
    duration: Io.Duration,
};

pub fn find(
    io: Io,
    arena: std.mem.Allocator,
    identity: *tls.Identity,
    options: Options,
) ![]const Found {
    var search: Search = undefined;
    try search.open(io, arena, identity, options.alias);
    defer search.close();

    var seen: std.ArrayList(Found) = .empty;
    const started: Io.Timestamp = .now(io, .awake);
    while (started.untilNow(io, .awake).nanoseconds < options.duration.nanoseconds) {
        try search.step();

        while (try search.at(seen.items.len)) |device| {
            try seen.append(arena, device);

            const wanted = options.wanted orelse continue;
            if (std.ascii.eqlIgnoreCase(device.alias, wanted)) {
                return arena.dupe(Found, &.{device});
            }
        }

        // NOTE: others answering multicast says nothing about the one that is wanted.
        const overdue = started.untilNow(io, .awake).nanoseconds >= wanted_patience.nanoseconds;
        if (options.wanted != null and overdue and !search.swept) {
            try search.sweepOnce();
        }
    }

    return seen.items;
}

fn serveForever(server: *server_module.Server, collector: *Collector) Io.Cancelable!void {
    while (true) {
        server.serve(collector) catch |err| {
            if (err == error.Canceled) {
                return error.Canceled;
            }
            std.log.debug("discovery: {t}", .{err});
        };
    }
}

fn receiveOne(multicast: *const Multicast, collector: *Collector) !void {
    try collector.io.checkCancel();

    var buffer: [4096]u8 = undefined;
    var sender: [4]u8 = undefined;
    const length = saltus_multicast_receive(
        multicast.handle,
        &buffer,
        buffer.len,
        &sender,
        poll_milliseconds,
    );
    if (length <= 0) {
        return;
    }

    const json = buffer[0..@intCast(length)];
    const device = protocol.parse(protocol.Device, collector.arena, json) catch return;
    try collector.add(device, .{ .ip4 = .{ .bytes = sender, .port = 0 } });
}

// NOTE: runs until canceled, answering announcements so that senders list this receiver.
pub fn advertise(
    io: Io,
    identity: *tls.Identity,
    alias: []const u8,
    listening_port: u16,
) anyerror!void {
    var arena_state: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var device: protocol.Device = .ours(alias, &identity.fingerprint, listening_port);
    device.announce = false;
    const answer = try protocol.stringify(arena, device);
    device.announce = true;
    const announcement = try protocol.stringify(arena, device);

    var multicast: Multicast = try .open();
    defer multicast.close();
    multicast.send(announcement);

    while (true) {
        try io.checkCancel();

        var buffer: [4096]u8 = undefined;
        var sender: [4]u8 = undefined;
        const length = saltus_multicast_receive(
            multicast.handle,
            &buffer,
            buffer.len,
            &sender,
            poll_milliseconds,
        );
        if (length <= 0) {
            continue;
        }

        var scratch: [8 * 1024]u8 = undefined;
        var fixed: std.heap.FixedBufferAllocator = .init(&scratch);
        const heard = protocol.parse(
            protocol.Device,
            fixed.allocator(),
            buffer[0..@intCast(length)],
        ) catch continue;
        const own = std.ascii.eqlIgnoreCase(heard.fingerprint, &identity.fingerprint);
        if (!own and heard.announce == true) {
            multicast.send(answer);
        }
    }
}
