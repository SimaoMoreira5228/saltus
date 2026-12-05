const std = @import("std");

const Channel = @import("transfer/channel.zig").Channel;
const chunks = @import("transfer/chunks.zig");
const qr_code = @import("qr_code.zig");
const Meter = @import("transfer/meter.zig").Meter;
const receiving = @import("transfer/receive.zig");
const sending = @import("transfer/send.zig");
const codes = @import("wormhole/code.zig");
const keys = @import("wormhole/keys.zig");
const sessions = @import("wormhole/session.zig");
const transit = @import("wormhole/transit.zig");

const Io = std.Io;

const usage =
    \\usage:
    \\  saltus send <file or folder>
    \\  saltus send --text <message>
    \\  saltus receive [code]
    \\
    \\options:
    \\  -o, --output <dir>      where received files go (default: current directory)
    \\  -y, --yes               accept the offer without asking
    \\  --replace               overwrite files that differ from the received ones
    \\  --mailbox <ws url>      mailbox server
    \\  --transit <host:port>   transit relay
    \\  --no-relay              direct connections only
    \\
;

const Command = enum { send, receive };

const Options = struct {
    command: Command,
    operand: ?[]const u8 = null,
    text: ?[]const u8 = null,
    output: []const u8 = ".",
    yes: bool = false,
    replace: bool = false,
    mailbox: []const u8 = sessions.public_mailbox,
    relay: ?[]const u8 = transit.public_relay,

    fn parse(args: []const [:0]const u8) error{Usage}!Options {
        if (args.len < 2) {
            return error.Usage;
        }

        var options: Options = .{
            .command = std.meta.stringToEnum(Command, args[1]) orelse return error.Usage,
        };

        var i: usize = 2;
        while (i < args.len) : (i += 1) {
            const arg: []const u8 = args[i];
            if (is(arg, "-y") or is(arg, "--yes")) {
                options.yes = true;
            } else if (is(arg, "--replace")) {
                options.replace = true;
            } else if (is(arg, "--no-relay")) {
                options.relay = null;
            } else if (is(arg, "-o") or is(arg, "--output")) {
                options.output = try value(args, &i);
            } else if (is(arg, "--text")) {
                options.text = try value(args, &i);
            } else if (is(arg, "--mailbox")) {
                options.mailbox = try value(args, &i);
            } else if (is(arg, "--transit")) {
                options.relay = try value(args, &i);
            } else if (std.mem.startsWith(u8, arg, "-") or options.operand != null) {
                return error.Usage;
            } else {
                options.operand = arg;
            }
        }

        const has_path = options.operand != null;
        const has_text = options.text != null;
        if (options.command == .send and has_path == has_text) {
            return error.Usage;
        }
        if (options.command == .receive and has_text) {
            return error.Usage;
        }

        return options;
    }

    fn is(arg: []const u8, name: []const u8) bool {
        return std.mem.eql(u8, arg, name);
    }

    fn value(args: []const [:0]const u8, i: *usize) error{Usage}![]const u8 {
        i.* += 1;
        if (i.* >= args.len) {
            return error.Usage;
        }
        return args[i.*];
    }
};

const Console = struct {
    io: Io,
    input: *Io.Reader,
    output: *Io.Writer,

    fn say(console: Console, comptime format: []const u8, args: anytype) !void {
        try console.output.print(format ++ "\n", args);
        try console.output.flush();
    }

    fn ask(console: Console, question: []const u8) ![]const u8 {
        try console.output.writeAll(question);
        try console.output.flush();

        const line = try console.input.takeDelimiter('\n') orelse return error.NoInput;
        return std.mem.trim(u8, line, " \t\r");
    }
};

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const arena = init.arena.allocator();
    try keys.initialize();

    var input_buffer: [1024]u8 = undefined;
    var output_buffer: [1024]u8 = undefined;
    var input = Io.File.stdin().readerStreaming(io, &input_buffer);
    var output = Io.File.stdout().writerStreaming(io, &output_buffer);
    const console: Console = .{
        .io = io,
        .input = &input.interface,
        .output = &output.interface,
    };

    const options = Options.parse(try init.minimal.args.toSlice(arena)) catch {
        try console.output.writeAll(usage);
        try console.output.flush();
        return 2;
    };

    const result = switch (options.command) {
        .send => send(console, arena, options, temporaryDirectory(init.environ_map)),
        .receive => receive(console, arena, options, init.environ_map),
    };
    result catch |err| {
        std.log.err("{s}", .{describe(err)});
        return 1;
    };

    return 0;
}

fn send(
    console: Console,
    arena: std.mem.Allocator,
    options: Options,
    temporary_directory: []const u8,
) !void {
    const io = console.io;
    const relay = if (options.relay) |text| try transit.Endpoint.parse(text) else null;
    const source: sending.Source = if (options.text) |text|
        .{ .text = text }
    else
        try .fromPath(io, arena, options.operand.?);

    var session: sessions.Session = undefined;
    try session.create(io, arena, options.mailbox, codes.default_word_count);
    defer session.close();

    const uri = try std.fmt.allocPrintSentinel(arena, "wormhole-transfer:{s}", .{session.code}, 0);
    try qr_code.print(io, console.output, uri);
    try console.say("code: {s}", .{session.code});
    try console.say("on the other side: saltus receive {s}", .{session.code});
    try session.establish();

    var meter: Meter = try .init(io);
    const sending_options: sending.Options = .{
        .relay = relay,
        .temporary_directory = temporary_directory,
    };
    try sending.run(io, &session, source, sending_options, &meter);

    session.mood = .happy;
    std.log.info("sent", .{});
}

fn receive(
    console: Console,
    arena: std.mem.Allocator,
    options: Options,
    environment: *const std.process.Environ.Map,
) !void {
    const io = console.io;
    const relay = if (options.relay) |text| try transit.Endpoint.parse(text) else null;
    const code = options.operand orelse try arena.dupe(u8, try console.ask("code: "));

    var session: sessions.Session = undefined;
    try session.join(io, arena, options.mailbox, code);
    defer session.close();
    try session.establish();

    const incoming: receiving.Incoming = try .wait(&session);
    switch (incoming.kind) {
        .text => {
            try console.say("{f}", .{sessions.printable(incoming.offer.message.?)});
            try incoming.acknowledgeText(&session);
            session.mood = .happy;
            return;
        },
        .chunks => {
            const target: chunks.Target = .{
                .directory = options.output,
                .state_directory = try stateDirectory(arena, environment),
                .replace = options.replace,
            };
            const peer = incoming.peer.?;
            const channel: *Channel = try .accept(io, &session, peer, relay);
            defer channel.close();

            try receiveChunks(console, arena, options, channel, target);
            session.mood = .happy;
            return;
        },
        .file => {
            const file = incoming.offer.file.?;
            try console.say("file {f}, {Bi:.1}", .{ sessions.printable(file.filename), file.filesize });
        },
        .directory => {
            const directory = incoming.offer.directory.?;
            try console.say("folder {f}, {d} files, {Bi:.1}", .{
                sessions.printable(directory.dirname),
                directory.numfiles,
                directory.numbytes,
            });
        },
    }

    if (!try confirmed(console, options)) {
        try receiving.Incoming.reject(&session);
        return error.Rejected;
    }

    var meter: Meter = try .init(io);
    try incoming.accept(io, &session, options.output, options.replace, relay, &meter);

    session.mood = .happy;
    std.log.info("received", .{});
}

fn receiveChunks(
    console: Console,
    arena: std.mem.Allocator,
    options: Options,
    channel: *Channel,
    target: chunks.Target,
) !void {
    const offered: chunks.Offered = try .receive(arena, channel);
    for (offered.names) |name| {
        try console.say("{f}", .{sessions.printable(name)});
    }
    try console.say("{d} files, {Bi:.1}", .{ offered.files, offered.bytes });

    if (!try confirmed(console, options)) {
        try chunks.reject(channel);
        return error.Rejected;
    }

    var meter: Meter = try .init(console.io);
    const report = try chunks.accept(console.io, arena, channel, offered, target, &meter);

    std.log.info("received {Bi:.1}, {Bi:.1} already here", .{
        report.received_bytes,
        report.reused_bytes,
    });
}

fn confirmed(console: Console, options: Options) !bool {
    if (options.yes) {
        return true;
    }

    return std.ascii.eqlIgnoreCase(try console.ask("accept? [y/N] "), "y");
}

fn stateDirectory(
    arena: std.mem.Allocator,
    environment: *const std.process.Environ.Map,
) ![]const u8 {
    if (environment.get("XDG_STATE_HOME") orelse environment.get("LOCALAPPDATA")) |base| {
        return std.fs.path.join(arena, &.{ base, "saltus", "partial" });
    }

    const home = environment.get("HOME") orelse return error.NoStateDirectory;
    return std.fs.path.join(arena, &.{ home, ".local", "state", "saltus", "partial" });
}

fn temporaryDirectory(environment: *const std.process.Environ.Map) []const u8 {
    return environment.get("TMPDIR") orelse
        environment.get("TEMP") orelse
        "/tmp";
}

fn describe(err: anyerror) []const u8 {
    return switch (err) {
        error.WrongCode => "wrong code: the other side could not be verified",
        error.InvalidCode => "a code looks like 7-guitarist-revenge",
        error.PeerUnreachable => "could not connect to the other side",
        error.Rejected => "transfer rejected",
        error.EndOfStream, error.ReadFailed, error.WriteFailed => "the connection was lost",
        error.NoStateDirectory => "set HOME or XDG_STATE_HOME so transfers can resume",
        error.UnsupportedSource => "only files and folders can be sent",
        error.BaleFailed, error.PeerFailed, error.MailboxRefused => "transfer failed",
        else => @errorName(err),
    };
}

test {
    _ = receiving;
    _ = sending;
    _ = chunks;
    _ = @import("transfer/meter.zig");
    _ = codes;
    _ = sessions;
    _ = transit;
    _ = @import("transfer/message.zig");
    _ = keys;
    _ = @import("wormhole/records.zig");
    _ = @import("wormhole/spake2.zig");
    _ = @import("wormhole/websocket.zig");
}
