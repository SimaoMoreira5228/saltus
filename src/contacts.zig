const std = @import("std");

const Console = @import("console.zig").Console;
const books = @import("contacts/book.zig");
const direct = @import("contacts/direct.zig");
const identities = @import("contacts/identity.zig");
const Meter = @import("transfer/meter.zig").Meter;
const chunks = @import("transfer/chunks.zig");
const sending = @import("transfer/send.zig");
const iroh = @import("wormhole/iroh.zig");
const sessions = @import("wormhole/session.zig");

const Io = std.Io;

pub fn directory(
    arena: std.mem.Allocator,
    environment: *const std.process.Environ.Map,
) ![]const u8 {
    if (environment.get("XDG_CONFIG_HOME") orelse environment.get("APPDATA")) |base| {
        return std.fs.path.join(arena, &.{ base, "saltus" });
    }

    const home = environment.get("HOME") orelse return error.NoConfigDirectory;
    return std.fs.path.join(arena, &.{ home, ".config", "saltus" });
}

pub fn manage(
    console: Console,
    arena: std.mem.Allocator,
    config: []const u8,
    operands: []const []const u8,
) !void {
    var book: books.Book = try .load(console.io, arena, config);

    if (operands.len == 0) {
        for (book.contacts.items) |contact| {
            try describe(console, contact);
        }
        if (book.contacts.items.len == 0) {
            std.log.info("no contacts yet; saltus pair makes one", .{});
        }
        return;
    }

    if (operands.len == 2 and std.mem.eql(u8, operands[0], "rm")) {
        return book.remove(operands[1]);
    }
    if (operands.len == 3 and std.mem.eql(u8, operands[0], "rename")) {
        return book.rename(operands[1], operands[2]);
    }
    if (operands.len == 2 and std.mem.eql(u8, operands[0], "ask")) {
        return book.permit(operands[1], null);
    }
    if ((operands.len == 2 or operands.len == 3) and std.mem.eql(u8, operands[0], "allow")) {
        const limit: u64 = if (operands.len == 2)
            std.math.maxInt(u64)
        else
            std.fmt.parseIntSizeSuffix(operands[2], 10) catch return error.InvalidSize;
        return book.permit(operands[1], limit);
    }
    return error.UnknownContactsCommand;
}

fn describe(console: Console, contact: books.Contact) !void {
    const name = sessions.printable(contact.name);
    const key = contact.id[0..16];
    const limit = contact.accept_up_to orelse return console.say("{f}  {s}", .{ name, key });

    if (limit == std.math.maxInt(u64)) {
        return console.say("{f}  {s}  accepts anything", .{ name, key });
    }
    try console.say("{f}  {s}  accepts up to {Bi:.1}", .{ name, key, limit });
}

pub fn openEndpoint(
    io: Io,
    arena: std.mem.Allocator,
    config: []const u8,
    use_relays: bool,
    listens: bool,
) !*iroh.Endpoint {
    const identity: identities.Identity = try .load(io, arena, config);
    return .open(arena, use_relays, .{
        .secret_key = &identity.seed,
        .listens = listens,
    });
}

// NOTE: two processes listening with one key would take each other's senders. The claim lasts until
// the file is closed.
pub fn claimListening(io: Io, arena: std.mem.Allocator, config: []const u8) !Io.File {
    try Io.Dir.cwd().createDirPath(io, config);
    const path = try std.fs.path.join(arena, &.{ config, "listen.lock" });

    return Io.Dir.cwd().createFile(io, path, .{
        .truncate = false,
        .lock = .exclusive,
        .lock_nonblocking = true,
    }) catch |err| {
        return if (err == error.WouldBlock) error.AlreadyListening else err;
    };
}

pub fn send(
    console: Console,
    arena: std.mem.Allocator,
    config: []const u8,
    contact: books.Contact,
    use_relays: bool,
    source: sending.Source,
) !void {
    var meter: Meter = try .init(console.io);
    const endpoint = try openEndpoint(console.io, arena, config, use_relays, false);
    try direct.send(console.io, arena, endpoint, contact, source, &meter);
    std.log.info("sent", .{});
}

pub const Accepting = struct {
    directory: []const u8,
    state_directory: []const u8,
    replace: bool,
    yes: bool,
    unattended: bool = false,
};

pub fn receive(
    console: Console,
    arena: std.mem.Allocator,
    offered: direct.Offered,
    options: Accepting,
) !void {
    defer offered.channel.close();

    if (offered.sender) |name| {
        try console.say("from {f} (contact)", .{sessions.printable(name)});
    }
    if (offered.offer.bale) |files| {
        for (files.names) |name| {
            try console.say("{f}", .{sessions.printable(name)});
        }
        try console.say("{Bi:.1}, entries: {d}", .{ files.bytes, files.entries });
    }

    const take = offered.permitted() or
        (!options.unattended and try console.confirmed(options.yes));
    if (take) {
        if (offered.offer.message) |text| {
            try console.say("{f}", .{sessions.printable(text)});
        }
    }
    try offered.answer(take);
    if (!take) {
        return error.Rejected;
    }

    const files = offered.offer.bale orelse return;
    var meter: Meter = try .init(console.io);
    const report = try chunks.accept(console.io, arena, offered.channel, files, .{
        .directory = options.directory,
        .state_directory = options.state_directory,
        .replace = options.replace,
    }, &meter);
    std.log.info("received {Bi:.1}, {Bi:.1} already here", .{
        report.received_bytes,
        report.reused_bytes,
    });
}

fn announce(arena: std.mem.Allocator, endpoint: *iroh.Endpoint, use_relays: bool) !void {
    if (!use_relays) {
        std.log.info("ready for contacts on this network", .{});
    } else if (try endpoint.reachesRelay(arena)) {
        std.log.info("ready; contacts elsewhere can find this inbox in a few seconds", .{});
    } else {
        std.log.warn("no relay reached; only contacts on this network can find this inbox", .{});
    }
}

// NOTE: serves one contact at a time, until the process is stopped.
pub fn inbox(
    console: Console,
    gpa: std.mem.Allocator,
    config: []const u8,
    use_relays: bool,
    options: Accepting,
) !void {
    const io = console.io;
    var memory: std.heap.ArenaAllocator = .init(gpa);
    defer memory.deinit();

    const claim = try claimListening(io, memory.allocator(), config);
    defer claim.close(io);

    std.log.info("receiving into {s}", .{options.directory});
    var announced = false;
    while (true) {
        _ = memory.reset(.retain_capacity);
        const arena = memory.allocator();

        const endpoint = try openEndpoint(io, arena, config, use_relays, true);
        if (!announced) {
            announced = true;
            try announce(arena, endpoint, use_relays);
        }
        const offered = direct.await(io, arena, endpoint, config) catch |err| {
            endpoint.close();
            std.log.warn("a contact could not be heard: {t}", .{err});
            try io.sleep(.fromSeconds(1), .awake);
            continue;
        };

        receive(console, arena, offered, options) catch |err| {
            if (err == error.Rejected) {
                std.log.info("declined; see saltus contacts allow", .{});
            } else {
                std.log.warn("transfer failed: {t}", .{err});
            }
        };
    }
}
