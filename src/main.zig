const std = @import("std");

const Channel = @import("transfer/channel.zig").Channel;
const chunks = @import("transfer/chunks.zig");
const code_prompt = @import("code_prompt.zig");
const command_line = @import("command_line.zig");
const Console = @import("console.zig").Console;
const doctor = @import("doctor.zig");
const listening = @import("localsend/receive.zig");
const nearby = @import("nearby.zig");
const package = @import("package");
const race = @import("race.zig");
const qr_code = @import("qr_code.zig");
const Meter = @import("transfer/meter.zig").Meter;
const receiving = @import("transfer/receive.zig");
const sending = @import("transfer/send.zig");
const codes = @import("wormhole/code.zig");
const contacts = @import("contacts.zig");
const books = @import("contacts/book.zig");
const pairing = @import("contacts/pair.zig");
const identities = @import("contacts/identity.zig");
const keys = @import("wormhole/keys.zig");
const sessions = @import("wormhole/session.zig");
const dht = @import("dht.zig");
const tickets = @import("ticket.zig");
const transit = @import("wormhole/transit.zig");

const Io = std.Io;
const Options = command_line.Options;
const usage = command_line.usage;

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

    const options = Options.parse(arena, try init.minimal.args.toSlice(arena)) catch {
        try console.output.writeAll(usage);
        try console.output.flush();
        return 2;
    };
    if (options.pipes()) {
        output = Io.File.stderr().writerStreaming(io, &output_buffer);
    }

    const result = switch (options.command) {
        .send => if (options.ticket or options.dht)
            sendRendezvous(console, arena, options)
        else if (options.to) |target|
            sendTo(console, arena, options, init.environ_map, target)
        else
            send(console, arena, options, init.environ_map),
        .receive => if (options.nearby)
            nearby.receive(console, arena, .{
                .name = options.name,
                .environment = init.environ_map,
            }, .{
                .directory = options.directory(),
                .replace = options.replace,
                .yes = options.yes,
                .pin = options.pin,
            })
        else
            receive(console, arena, options, init.environ_map),
        .pair => pair(console, arena, options, init.environ_map),
        .contacts => manageContacts(console, arena, options, init.environ_map),
        .inbox => keepInbox(console, init.gpa, arena, options, init.environ_map),
        .version => console.say("saltus {s}", .{package.version}),
        .doctor => diagnose(console, arena, options, init.environ_map),
        .nearby => nearby.list(console, arena, .{
            .name = options.name,
            .environment = init.environ_map,
        }),
    };
    result catch |err| {
        std.log.err("{s}", .{describe(err)});
        return 1;
    };

    return 0;
}

fn sendRendezvous(console: Console, arena: std.mem.Allocator, options: Options) !void {
    const relay = if (options.relay) |text| try transit.Endpoint.parse(text) else null;
    const source: sending.Source = if (options.text) |text|
        .{ .text = text }
    else
        try .fromPaths(console.io, arena, options.operands);
    const use_relays = transit.usesPublicRelays(relay);
    if (options.dht) {
        return dht.send(console, arena, use_relays, source);
    }

    try tickets.send(console, arena, use_relays, source);
}

// NOTE: a contact's name wins over a nearby device that calls itself the same.
fn sendTo(
    console: Console,
    arena: std.mem.Allocator,
    options: Options,
    environment: *const std.process.Environ.Map,
    target: []const u8,
) !void {
    const config = try contacts.directory(arena, environment);
    const book: books.Book = try .load(console.io, arena, config);
    if (book.named(target)) |found| {
        if (options.pin != null) {
            return error.PinNotUsed;
        }
        const relay = if (options.relay) |text| try transit.Endpoint.parse(text) else null;
        const source: sending.Source = if (options.text) |text|
            .{ .text = text }
        else
            try .fromPaths(console.io, arena, options.operands);
        const use_relays = transit.usesPublicRelays(relay);
        return contacts.send(console, arena, config, book.contacts.items[found], use_relays, source);
    }

    try nearby.send(console, arena, .{
        .name = options.name,
        .environment = environment,
    }, target, content(options), options.pin);
}

fn manageContacts(
    console: Console,
    arena: std.mem.Allocator,
    options: Options,
    environment: *const std.process.Environ.Map,
) !void {
    const config = try contacts.directory(arena, environment);
    try contacts.manage(console, arena, config, options.operands);
}

fn keepInbox(
    console: Console,
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    options: Options,
    environment: *const std.process.Environ.Map,
) !void {
    const relay = if (options.relay) |text| try transit.Endpoint.parse(text) else null;
    const target = options.output orelse downloads: {
        const home = environment.get("HOME") orelse
            environment.get("USERPROFILE") orelse
            return error.NoInboxDirectory;
        break :downloads try std.fs.path.join(arena, &.{ home, "Downloads", "Saltus" });
    };

    const config = try contacts.directory(arena, environment);
    try contacts.inbox(console, gpa, config, transit.usesPublicRelays(relay), .{
        .directory = target,
        .state_directory = try stateDirectory(arena, environment),
        .replace = options.replace,
        .yes = false,
        .unattended = true,
    });
}

fn diagnose(
    console: Console,
    arena: std.mem.Allocator,
    options: Options,
    environment: *const std.process.Environ.Map,
) !void {
    try doctor.run(console, arena, .{
        .mailbox = options.mailbox,
        .relay = options.relay,
        .config = try contacts.directory(arena, environment),
    });
}

// SECURITY: a contact is lasting, so both sides compare verifiers and `--yes` does not answer.
fn pair(
    console: Console,
    arena: std.mem.Allocator,
    options: Options,
    environment: *const std.process.Environ.Map,
) !void {
    const io = console.io;
    const config = try contacts.directory(arena, environment);
    const identity: identities.Identity = try .load(io, arena, config);
    var book: books.Book = try .load(io, arena, config);

    var session: sessions.Session = undefined;
    if (options.operands.len == 1) {
        try session.join(io, arena, options.mailbox, options.operands[0]);
    } else {
        try session.create(io, arena, options.mailbox, codes.default_word_count);
    }
    defer session.close();
    if (options.operands.len == 0) {
        try console.say("code: {s}", .{session.code});
        try console.say("on the other side: saltus pair {s}", .{session.code});
    }
    try session.establish();
    try compareVerifiers(console, &session);

    const name = try pairing.exchange(&session, &book, .{
        .name = try nearby.alias(arena, .{
            .name = options.name,
            .environment = environment,
        }),
        .id = &identity.id,
    });
    session.mood = .happy;
    try console.say("paired with {f}", .{sessions.printable(name)});
}

fn content(options: Options) nearby.Content {
    if (options.text) |text| {
        return .{ .text = text };
    }
    return .{ .paths = options.operands };
}

fn send(
    console: Console,
    arena: std.mem.Allocator,
    options: Options,
    environment: *const std.process.Environ.Map,
) !void {
    const io = console.io;
    const relay = if (options.relay) |text| try transit.Endpoint.parse(text) else null;
    const streams = options.operands.len == 1 and std.mem.eql(u8, options.operands[0], "-");
    const source: sending.Source = if (options.text) |text|
        .{ .text = text }
    else if (streams)
        .stdin
    else
        try .fromPaths(io, arena, options.operands);

    // NOTE: opened this early so that its relay is usually ready by the time anyone answers.
    var iroh_endpoint = if (options.text == null) transit.openIroh(arena, relay) else null;
    defer if (iroh_endpoint) |endpoint| {
        endpoint.close();
    };

    var session: sessions.Session = undefined;
    try session.create(io, arena, options.mailbox, codes.default_word_count);
    defer session.close();

    const uri = try std.fmt.allocPrintSentinel(arena, "wormhole-transfer:{s}", .{session.code}, 0);
    try qr_code.print(io, console.output, uri);
    try console.say("code: {s}", .{session.code});
    try console.say("on the other side: saltus receive {s}", .{session.code});
    // NOTE: a nearby device has no verifier to compare, so `--verify` keeps to the code.
    const picks_nearby = !streams and !options.code_only and !options.verify and
        try console.interactive();
    var meter: Meter = try .init(io);
    if (picks_nearby) {
        const own = try nearby.alias(arena, .{
            .name = options.name,
            .environment = environment,
        });
        var winner = try race.send(console, arena, &session, own, content(options));
        switch (winner) {
            .code => {},
            .nearby => |*proposal| {
                defer proposal.close();
                session.abandon();
                try proposal.upload(&meter);
                std.log.info("sent", .{});
                return;
            },
        }
    } else {
        try session.establish();
    }
    if (options.verify) {
        try compareVerifiers(console, &session);
    }

    const sending_options: sending.Options = .{
        .relay = relay,
        .iroh = &iroh_endpoint,
        .temporary_directory = temporaryDirectory(environment),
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
    if (options.pipes() and try Io.File.stdout().isTty(io)) {
        return error.OutputIsTerminal;
    }
    const relay = if (options.relay) |text| try transit.Endpoint.parse(text) else null;
    var code_buffer: [2048]u8 = undefined;
    const listens = options.operands.len == 0 and !options.code_only and !options.verify and
        try console.interactive();
    const code = if (options.operands.len == 1)
        options.operands[0]
    else if (listens) code: {
        const config = try contacts.directory(arena, environment);
        const nearby_options: listening.Options = .{
            .alias = try nearby.alias(arena, .{
                .name = options.name,
                .environment = environment,
            }),
            .directory = options.directory(),
            .replace = options.replace,
        };
        const reachable: race.Reachable = .{
            .config = config,
            .use_relays = transit.usesPublicRelays(relay),
            .paired = (try books.Book.load(io, arena, config)).contacts.items.len != 0,
        };
        switch (try race.receive(console, arena, nearby_options, reachable, &code_buffer)) {
            .code => |typed| break :code typed,
            .nearby => return,
            .contact => |offered| return contacts.receive(console, arena, offered, .{
                .directory = options.directory(),
                .state_directory = try stateDirectory(arena, environment),
                .replace = options.replace,
                .yes = options.yes,
            }),
        }
    } else try code_prompt.read(io, console.input, console.output, &code_buffer);

    if (dht.isCode(code)) {
        if (options.pipes()) {
            return error.CannotPipe;
        }
        return dht.receive(console, arena, transit.usesPublicRelays(relay), code, .{
            .directory = options.directory(),
            .state_directory = try stateDirectory(arena, environment),
            .replace = options.replace,
            .yes = options.yes,
        });
    }

    if (std.mem.startsWith(u8, code, tickets.prefix)) {
        if (options.pipes()) {
            return error.CannotPipe;
        }
        const use_relays = transit.usesPublicRelays(relay);
        return tickets.receive(console, arena, use_relays, code, .{
            .directory = options.directory(),
            .state_directory = try stateDirectory(arena, environment),
            .replace = options.replace,
            .yes = options.yes,
        });
    }

    var session: sessions.Session = undefined;
    try session.join(io, arena, options.mailbox, code);
    defer session.close();
    // NOTE: chunks arrive out of order, so a pipe asks for the plain offers instead.
    session.takes_chunks = !options.pipes();
    try session.establish();
    if (options.verify) {
        try compareVerifiers(console, &session);
    }

    const incoming: receiving.Incoming = try .wait(&session);
    switch (incoming.kind) {
        .stream => {
            const stream = incoming.offer.stream.?;
            try console.say("stream {f}, size unknown", .{sessions.printable(stream.name)});
        },
        .text => {
            const message = incoming.offer.message.?;
            if (options.pipes()) {
                try Io.File.stdout().writeStreamingAll(io, message);
            } else {
                try console.say("{f}", .{sessions.printable(message)});
            }
            try incoming.acknowledgeText(&session);
            session.mood = .happy;
            return;
        },
        .chunks => {
            const offered = incoming.offer.bale.?;
            for (offered.names) |name| {
                try console.say("{f}", .{sessions.printable(name)});
            }
            try console.say("{Bi:.1}, entries: {d}", .{ offered.bytes, offered.entries });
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

    if (options.pipes() and incoming.kind != .file and incoming.kind != .stream) {
        try receiving.Incoming.reject(&session);
        return error.CannotPipe;
    }

    if (!try console.confirmed(options.yes)) {
        try receiving.Incoming.reject(&session);
        return error.Rejected;
    }

    var meter: Meter = try .init(io);
    if (incoming.kind != .chunks) {
        if (options.pipes()) {
            try incoming.pipe(io, &session, relay, &meter);
        } else {
            try incoming.accept(io, &session, options.directory(), options.replace, relay, &meter);
        }
        session.mood = .happy;
        std.log.info("received", .{});
        return;
    }

    const target: chunks.Target = .{
        .directory = options.directory(),
        .state_directory = try stateDirectory(arena, environment),
        .replace = options.replace,
    };
    const channel: *Channel = try .accept(io, &session, incoming.peer.?, relay);
    defer channel.close();

    const offered = incoming.offer.bale.?;
    const report = try chunks.accept(io, arena, channel, offered, target, &meter);

    session.mood = .happy;
    std.log.info("received {Bi:.1}, {Bi:.1} already here", .{
        report.received_bytes,
        report.reused_bytes,
    });
}

// SECURITY: `--yes` does not answer this, as only a person can compare the two screens.
fn compareVerifiers(console: Console, session: *sessions.Session) !void {
    const verifier = session.verifier();
    try console.output.writeAll("verifier: ");
    try codes.verifierWords(console.output, verifier);
    try console.say("\nfor stock wormhole: {x}", .{&verifier});

    if (std.ascii.eqlIgnoreCase(try console.ask("same on the other side? [y/N] "), "y")) {
        return;
    }

    try session.send(.{ .@"error" = "verifier mismatch" });
    return error.VerifierMismatch;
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
        error.CannotPipe => "only a single file, a stream or a message can go to a pipe",
        error.OutputIsTerminal => "-o - needs a pipe or a file to write to, not a terminal",
        error.OutputFailed => "could not write to standard output",
        error.Interrupted => "interrupted",
        error.VerifierMismatch => "the verifiers were not confirmed",
        error.EndOfStream, error.ReadFailed, error.WriteFailed => "the connection was lost",
        error.NoStateDirectory => "set HOME or XDG_STATE_HOME so transfers can resume",
        error.UnsupportedSource => "only files and folders can be sent",
        error.DuplicateName => "two of the paths have the same name",
        error.TooManyPaths => "too many paths; put them in a folder and send that",
        error.UnknownContact => "no contact has that name; see saltus contacts",
        error.NameTaken => "that name is already in use",
        error.UnknownContactsCommand => "use saltus contacts [rm | rename | allow | ask] <name>",
        error.InvalidSize => "a size looks like 500MB or 2GiB",
        error.NoInboxDirectory => "set HOME, or say where with -o",
        error.NotPairing => "the other side is not running saltus pair",
        error.IrohUnavailable => "this needs iroh, which is unavailable",
        error.NobodyPublishing => "nobody is publishing that code right now",
        error.NoDhtNodes => "could not reach the DHT",
        error.DhtRefused => "no DHT node would keep the record",
        error.RecordTooLarge => "this device has too many addresses for a DHT record",
        error.InvalidRecord => "the record found is not for this code",
        error.InvalidTicket => "that ticket is damaged or incomplete",
        error.NoConfigDirectory => "set HOME or XDG_CONFIG_HOME so contacts can be kept",
        error.DeviceNotFound => "no nearby device has that name; try saltus nearby",
        error.FingerprintMismatch => "the device did not present the certificate it announced",
        error.MulticastUnavailable => "this network does not allow discovery; use --to <ip>",
        error.PinRequired => "the other side asks for a PIN; pass it with --pin",
        error.WrongPin => "the other side did not accept that PIN",
        error.TooManyAttempts => "too many wrong PINs; the other side has stopped listening to them",
        error.PinNotUsed => "contacts have no PIN; --pin is for nearby devices",
        error.AlreadyListening => "another saltus is already taking what contacts send",
        error.PeerBusy => "the other side is busy with another transfer",
        error.PeerCanceled => "the other side canceled the transfer",
        error.OfferMismatch => "the sender's files do not match what was offered",
        error.BaleFailed, error.PeerFailed, error.MailboxRefused => "transfer failed",
        else => @errorName(err),
    };
}

test {
    _ = nearby;
    _ = @import("localsend/protocol.zig");
    _ = @import("localsend/sweep.zig");
    _ = contacts;
    _ = tickets;
    _ = dht;
    _ = @import("dht/bencode.zig");
    _ = @import("dht/client.zig");
    _ = @import("dht/secret.zig");
    _ = books;
    _ = race;
    _ = receiving;
    _ = sending;
    _ = chunks;
    _ = code_prompt;
    _ = @import("transfer/disk.zig");
    _ = @import("transfer/meter.zig");
    _ = codes;
    _ = sessions;
    _ = transit;
    _ = @import("wormhole/iroh.zig");
    _ = @import("wormhole/interfaces.zig");
    _ = @import("transfer/message.zig");
    _ = keys;
    _ = @import("wormhole/records.zig");
    _ = @import("wormhole/spake2.zig");
    _ = @import("wormhole/websocket.zig");
}
