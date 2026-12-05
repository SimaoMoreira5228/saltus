const std = @import("std");

const code_prompt = @import("code_prompt.zig");
const Console = @import("console.zig").Console;
const contacts = @import("contacts.zig");
const direct = @import("contacts/direct.zig");
const Client = @import("localsend/client.zig").Client;
const discovery = @import("localsend/discovery.zig");
const protocol = @import("localsend/protocol.zig");
const receiving = @import("localsend/receive.zig");
const sending = @import("localsend/send.zig");
const tls = @import("localsend/tls.zig");
const nearby = @import("nearby.zig");
const Meter = @import("transfer/meter.zig").Meter;
const iroh = @import("wormhole/iroh.zig");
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
pub fn send(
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

// NOTE: an offer waits at the gate until the code prompt has let go of the terminal.
const Gate = struct {
    io: Io,
    offered: Io.Event = .unset,
    granted: Io.Event = .unset,
};

const GatedPrompt = struct {
    gate: *Gate,
    prompt: nearby.Prompt,

    pub fn accept(
        gated: GatedPrompt,
        sender: []const u8,
        files: []const protocol.File,
        total: u64,
        message: bool,
    ) !bool {
        const gate = gated.gate;
        gate.offered.set(gate.io);
        try gate.granted.wait(gate.io);
        return gated.prompt.accept(sender, files, total, message);
    }
};

const Waiting = union(enum) {
    code: anyerror![]const u8,
    offer: Io.Cancelable!void,
    contact: anyerror!direct.Offered,
};

// NOTE: where contacts can reach this install; without any, nothing listens for them.
pub const Reachable = struct {
    config: []const u8,
    use_relays: bool,
    paired: bool,
};

pub const Received = union(enum) {
    code: []const u8,
    contact: direct.Offered,
    nearby,
};

// SECURITY: `--yes` never reaches here, as anyone on the network can make a nearby offer.
pub fn receive(
    console: Console,
    arena: std.mem.Allocator,
    options: receiving.Options,
    reachable: ?Reachable,
    code_buffer: []u8,
) !Received {
    const io = console.io;
    var gate: Gate = .{ .io = io };
    const prompt: GatedPrompt = .{
        .gate = &gate,
        .prompt = .{ .console = console, .yes = false },
    };

    var meter: Meter = try .init(io);
    var listener: receiving.Listener(GatedPrompt) = undefined;
    listener.open(io, arena, options, prompt, &meter) catch |err| {
        std.log.warn("nearby devices are unavailable: {t}", .{err});
        const typed = try code_prompt.read(io, console.input, console.output, code_buffer);
        return .{ .code = typed };
    };
    defer listener.close();

    const claim = if (reachable) |own| claimContacts(io, arena, own) else null;
    defer if (claim) |file| {
        file.close(io);
    };

    while (true) {
        gate.offered.reset();
        gate.granted.reset();
        var serving = try io.concurrent(receiving.Listener(GatedPrompt).serve, .{&listener});
        defer serving.cancel(io) catch |err| {
            if (err != error.Canceled) {
                std.log.debug("stopped listening: {t}", .{err});
            }
        };

        const endpoint = if (claim != null) listenForContacts(io, arena, reachable.?) else null;
        var contact_won = false;
        defer if (endpoint) |idle| {
            if (!contact_won) {
                idle.close();
            }
        };

        {
            var results: [3]Waiting = undefined;
            var select: Io.Select(Waiting) = .init(io, &results);
            defer select.cancelDiscard();

            // NOTE: runs before the cancel above, which cannot reach a task blocked inside iroh.
            defer if (endpoint) |idle| {
                if (!contact_won) {
                    idle.cancel();
                }
            };

            try select.concurrent(.code, code_prompt.read, .{
                io,
                console.input,
                console.output,
                code_buffer,
            });
            try select.concurrent(.offer, Io.Event.wait, .{ &gate.offered, io });
            if (endpoint) |waiting| {
                try select.concurrent(.contact, direct.await, .{
                    io,
                    arena,
                    waiting,
                    reachable.?.config,
                });
            }

            switch (try select.await()) {
                .code => |typed| return .{ .code = try typed },
                .offer => |offered| try offered,
                .contact => |arrived| {
                    const offered = try arrived;
                    contact_won = true;
                    try console.say("", .{});
                    return .{ .contact = offered };
                },
            }
        }

        try console.say("", .{});
        gate.granted.set(io);
        serving.await(io) catch |err| {
            if (err == error.Rejected) {
                continue;
            }
            return err;
        };

        std.log.info("received", .{});
        return .nearby;
    }
}

fn claimContacts(io: Io, arena: std.mem.Allocator, own: Reachable) ?Io.File {
    if (!iroh.enabled or !own.paired) {
        return null;
    }

    return contacts.claimListening(io, arena, own.config) catch |err| {
        if (err == error.AlreadyListening) {
            std.log.info("another saltus is already taking what contacts send", .{});
        } else {
            std.log.warn("contacts cannot reach this device: {t}", .{err});
        }
        return null;
    };
}

fn listenForContacts(io: Io, arena: std.mem.Allocator, own: Reachable) ?*iroh.Endpoint {
    return contacts.openEndpoint(io, arena, own.config, own.use_relays, true) catch |err| {
        std.log.warn("contacts cannot reach this device: {t}", .{err});
        return null;
    };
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
        if (Proposal.make(io, arena, client, alias, content, null)) |proposal| {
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
