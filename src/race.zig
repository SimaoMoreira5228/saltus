const std = @import("std");

const Console = @import("console.zig").Console;
const Client = @import("localsend/client.zig").Client;
const discovery = @import("localsend/discovery.zig");
const sending = @import("localsend/send.zig");
const tls = @import("localsend/tls.zig");
const sessions = @import("wormhole/session.zig");

const Io = std.Io;
const Proposal = sending.Proposal;

pub const Winner = union(enum) {
    code,
    nearby: Proposal,
};

const Outcome = union(enum) {
    code: anyerror!void,
    nearby: anyerror!Proposal,
};

// NOTE: whoever accepts first wins; the code stays valid while a nearby device is still deciding.
pub fn run(
    console: Console,
    arena: std.mem.Allocator,
    session: *sessions.Session,
    alias: []const u8,
    content: sending.Content,
) !Winner {
    const io = console.io;
    const identity = try arena.create(tls.Identity);
    try identity.generate();

    var results: [2]Outcome = undefined;
    var select: Io.Select(Outcome) = .init(io, &results);
    defer while (select.cancel()) |outcome| {
        discard(outcome);
    };

    try select.concurrent(.code, sessions.Session.establish, .{session});
    try select.concurrent(.nearby, pick, .{ console, arena, identity, alias, content });

    while (true) {
        switch (try select.await()) {
            .code => |established| {
                try established;
                return .code;
            },
            .nearby => |picked| {
                const proposal = picked catch |err| {
                    if (err != error.NoInput) {
                        std.log.warn("nearby devices are unavailable: {t}", .{err});
                    }
                    continue;
                };
                return .{ .nearby = proposal };
            },
        }
    }
}

fn discard(outcome: Outcome) void {
    switch (outcome) {
        .code => {},
        .nearby => |picked| {
            var proposal = picked catch return;
            proposal.withdraw();
            proposal.close();
        },
    }
}

fn pick(
    console: Console,
    arena: std.mem.Allocator,
    identity: *tls.Identity,
    alias: []const u8,
    content: sending.Content,
) anyerror!Proposal {
    const io = console.io;
    var search: discovery.Search = undefined;
    try search.open(io, arena, identity, alias);
    defer search.close();

    try console.say("or type the number of a nearby device:", .{});
    var listed: usize = 0;
    while (true) {
        const device = try choose(console, &search, &listed);

        search.pause();
        try console.say("waiting for {f} to accept", .{sessions.printable(device.alias)});
        const client: Client = try .init(io, arena, identity, device.address, device.fingerprint);
        if (Proposal.make(io, arena, client, alias, content)) |proposal| {
            return proposal;
        } else |err| {
            if (err == error.Canceled) {
                return error.Canceled;
            }
            try console.say("{f} did not take it: {t}", .{ sessions.printable(device.alias), err });
        }
        try search.@"resume"();
    }
}

const Choosing = union(enum) {
    line: anyerror![]const u8,
    listing: anyerror!void,
};

fn choose(console: Console, search: *discovery.Search, listed: *usize) !discovery.Found {
    const io = console.io;

    while (true) {
        const line = line: {
            var results: [2]Choosing = undefined;
            var select: Io.Select(Choosing) = .init(io, &results);
            defer select.cancelDiscard();

            try select.concurrent(.line, Console.ask, .{ console, "" });
            try select.concurrent(.listing, list, .{ console, search, listed });
            switch (try select.await()) {
                .line => |line| break :line try line,
                .listing => |listing| {
                    try listing;
                    unreachable;
                },
            }
        };

        const number = std.fmt.parseInt(usize, line, 10) catch 0;
        if (number != 0) {
            if (try search.at(number - 1)) |device| {
                return device;
            }
        }
        try console.say("no device has that number", .{});
    }
}

fn list(console: Console, search: *discovery.Search, listed: *usize) anyerror!void {
    while (true) {
        try search.step();

        while (try search.at(listed.*)) |device| {
            listed.* += 1;
            try console.say("  [{d}] {f} (LocalSend)", .{
                listed.*,
                sessions.printable(device.alias),
            });
        }
    }
}
