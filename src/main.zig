const std = @import("std");

const receiving = @import("transfer/receive.zig");
const sending = @import("transfer/send.zig");
const codes = @import("wormhole/code.zig");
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
        .receive => receive(console, arena, options),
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
        .{ .path = options.operand.? };

    const prepared: sending.Prepared = try .init(io, arena, source, temporary_directory);
    defer prepared.deinit(io);

    var session: sessions.Session = undefined;
    try session.create(io, arena, options.mailbox, codes.default_word_count);
    defer session.close();

    try console.say("code: {s}", .{session.code});
    try console.say("on the other side: saltus receive {s}", .{session.code});
    try session.establish();

    const progress = std.Progress.start(io, .{});
    defer progress.end();
    try sending.run(io, &session, &prepared, relay, progress);

    session.mood = .happy;
    std.log.info("sent", .{});
}

fn receive(console: Console, arena: std.mem.Allocator, options: Options) !void {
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

    if (!options.yes and !std.ascii.eqlIgnoreCase(try console.ask("accept? [y/N] "), "y")) {
        try receiving.Incoming.reject(&session);
        return error.Rejected;
    }

    const progress = std.Progress.start(io, .{});
    defer progress.end();
    try incoming.accept(io, &session, options.output, relay, progress);

    session.mood = .happy;
    std.log.info("received", .{});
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
        error.UnsupportedSource => "only files and folders can be sent",
        error.BaleFailed, error.PeerFailed, error.MailboxRefused => "transfer failed",
        else => @errorName(err),
    };
}

test {
    _ = receiving;
    _ = sending;
    _ = codes;
    _ = sessions;
    _ = transit;
    _ = @import("wormhole/keys.zig");
    _ = @import("wormhole/records.zig");
    _ = @import("wormhole/spake2.zig");
    _ = @import("wormhole/websocket.zig");
}
