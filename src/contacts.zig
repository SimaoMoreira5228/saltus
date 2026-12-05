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
            try console.say("{f}  {s}", .{ sessions.printable(contact.name), contact.id[0..16] });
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
    return error.UnknownContactsCommand;
}

pub fn openEndpoint(
    io: Io,
    arena: std.mem.Allocator,
    config: []const u8,
    use_relays: bool,
) !*iroh.Endpoint {
    const identity: identities.Identity = try .load(io, arena, config);
    return .open(arena, use_relays, &identity.seed);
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
    const endpoint = try openEndpoint(console.io, arena, config, use_relays);
    try direct.send(console.io, arena, endpoint, contact, source, &meter);
    std.log.info("sent", .{});
}

pub const Accepting = struct {
    directory: []const u8,
    state_directory: []const u8,
    replace: bool,
    yes: bool,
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

    const take = try console.confirmed(options.yes);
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
