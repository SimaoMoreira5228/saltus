const std = @import("std");
const builtin = @import("builtin");

const Console = @import("console.zig").Console;
const discovery = @import("localsend/discovery.zig");
const protocol = @import("localsend/protocol.zig");
const receiving = @import("localsend/receive.zig");
const sending = @import("localsend/send.zig");
const tls = @import("localsend/tls.zig");
const Meter = @import("transfer/meter.zig").Meter;
const sessions = @import("wormhole/session.zig");

const Io = std.Io;

pub const Content = sending.Content;

const listing_time: Io.Duration = .fromSeconds(3);

pub const Identification = struct {
    name: ?[]const u8,
    environment: *const std.process.Environ.Map,
};

pub const Receiving = struct {
    directory: []const u8,
    replace: bool,
    yes: bool,
    pin: ?[]const u8 = null,
};

pub fn list(
    console: Console,
    arena: std.mem.Allocator,
    identification: Identification,
) !void {
    const identity = try arena.create(tls.Identity);
    try identity.generate();
    defer identity.deinit();

    const devices = try discovery.find(console.io, arena, identity, .{
        .alias = try alias(arena, identification),
        .duration = listing_time,
    });
    for (devices) |device| {
        try console.say("{f}  {f}  LocalSend  {f}", .{
            sessions.printable(device.alias),
            sessions.printable(device.model),
            device.address,
        });
    }
    if (devices.len == 0) {
        std.log.info("no devices found", .{});
    }
}

pub fn send(
    console: Console,
    arena: std.mem.Allocator,
    identification: Identification,
    target: []const u8,
    content: Content,
    pin: ?[]const u8,
) !void {
    var meter: Meter = try .init(console.io);
    const own = try alias(arena, identification);
    std.log.info("nearby protocol: LocalSend", .{});
    try sending.run(console.io, arena, own, target, content, pin, &meter);
    std.log.info("sent", .{});
}

pub const Prompt = struct {
    console: Console,
    yes: bool,

    pub fn accept(
        prompt: Prompt,
        sender: []const u8,
        files: []const protocol.File,
        total: u64,
        message: bool,
    ) !bool {
        const console = prompt.console;
        try console.say("from {f} (LocalSend)", .{sessions.printable(sender)});
        if (!message) {
            for (files) |file| {
                try console.say("{f}", .{sessions.printable(file.fileName)});
            }
            try console.say("{Bi:.1}, files: {d}", .{ total, files.len });
        }

        if (!try console.confirmed(prompt.yes)) {
            return false;
        }
        if (message) {
            try console.say("{f}", .{sessions.printable(files[0].preview.?)});
        }
        return true;
    }
};

pub fn receive(
    console: Console,
    arena: std.mem.Allocator,
    identification: Identification,
    options: Receiving,
) !void {
    const receiver_options: receiving.Options = .{
        .alias = try alias(arena, identification),
        .directory = options.directory,
        .replace = options.replace,
        .pin = options.pin,
    };
    const prompt: Prompt = .{ .console = console, .yes = options.yes };

    var meter: Meter = try .init(console.io);
    var listener: receiving.Listener(Prompt) = undefined;
    try listener.open(console.io, arena, receiver_options, prompt, &meter);
    defer listener.close();
    try listener.serve();
    std.log.info("received", .{});
}

pub fn alias(arena: std.mem.Allocator, identification: Identification) ![]const u8 {
    if (identification.name) |name| {
        return name;
    }
    if (builtin.os.tag == .windows) {
        return identification.environment.get("COMPUTERNAME") orelse "saltus";
    }

    var buffer: [std.posix.HOST_NAME_MAX]u8 = undefined;
    const name = std.posix.gethostname(&buffer) catch return "saltus";
    return arena.dupe(u8, name);
}
