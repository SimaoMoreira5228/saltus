const std = @import("std");

const sessions = @import("wormhole/session.zig");
const transit = @import("wormhole/transit.zig");

pub const usage =
    \\usage:
    \\  saltus send <files or folders>          code, or pick a nearby device
    \\  saltus send -                           stream standard input, with a code
    \\  saltus send --text <message>
    \\  saltus send --ticket <files or folders>  a long string instead of a code, no server
    \\  saltus send --dht <files or folders>     five words, no server, found over the DHT (experimental)
    \\  saltus send --to <contact|nearby name|ip[:port]> <files or folders | --text message>
    \\  saltus receive [code|ticket]            neither: type one, or accept a nearby device
    \\  saltus receive --nearby
    \\  saltus receive [code] -o -              write a file, stream or message to a pipe
    \\  saltus nearby
    \\  saltus doctor                           what works from this machine and network
    \\  saltus version
    \\  saltus pair [code]                      make a contact, once, with a code
    \\  saltus contacts [rm <name> | rename <name> <new name>]
    \\  saltus contacts allow <name> [size]     take their offers unasked, up to a size like 2GiB
    \\  saltus contacts ask <name>              ask about their offers again
    \\  saltus inbox                            keep receiving what allowed contacts send
    \\
    \\options:
    \\  --code                  wormhole code only, without nearby devices
    \\  --pin <pin>             LocalSend PIN: the one asked for, or one to ask of senders
    \\  --name <name>           how nearby devices see this one (default: host name)
    \\  -o, --output <dir>      where received files go (default: current directory;
    \\                          inbox: Downloads/Saltus)
    \\  -y, --yes               accept the offer without asking
    \\  --verify                compare a verifier with the other side before going on
    \\  --replace               overwrite files that differ from the received ones
    \\  --mailbox <ws url>      mailbox server
    \\  --transit <host:port>   transit relay
    \\  --iroh-relay <url>      iroh relay of your own, instead of the public ones
    \\  --no-relay              direct connections only
    \\
;

pub const Command = enum { send, receive, nearby, pair, contacts, inbox, doctor, version };

pub const Options = struct {
    command: Command,
    operands: []const []const u8 = &.{},
    text: ?[]const u8 = null,
    to: ?[]const u8 = null,
    name: ?[]const u8 = null,
    pin: ?[]const u8 = null,
    nearby: bool = false,
    code_only: bool = false,
    ticket: bool = false,
    dht: bool = false,
    output: ?[]const u8 = null,
    yes: bool = false,
    replace: bool = false,
    verify: bool = false,
    mailbox: []const u8 = sessions.public_mailbox,
    relay: ?[]const u8 = transit.public_relay,
    iroh_relay: ?[]const u8 = null,
    no_relay: bool = false,

    pub fn pipes(options: Options) bool {
        return std.mem.eql(u8, options.directory(), "-");
    }

    pub fn directory(options: Options) []const u8 {
        return options.output orelse ".";
    }

    pub fn parse(arena: std.mem.Allocator, args: []const [:0]const u8) !Options {
        if (args.len < 2) {
            return error.Usage;
        }

        var options: Options = .{
            .command = std.meta.stringToEnum(Command, args[1]) orelse return error.Usage,
        };

        var operands: std.ArrayList([]const u8) = .empty;
        var i: usize = 2;
        while (i < args.len) : (i += 1) {
            const arg: []const u8 = args[i];
            if (is(arg, "-y") or is(arg, "--yes")) {
                options.yes = true;
            } else if (is(arg, "--verify")) {
                options.verify = true;
            } else if (is(arg, "--replace")) {
                options.replace = true;
            } else if (is(arg, "--no-relay")) {
                options.relay = null;
                options.no_relay = true;
            } else if (is(arg, "-o") or is(arg, "--output")) {
                options.output = try value(args, &i);
            } else if (is(arg, "--to")) {
                options.to = try value(args, &i);
            } else if (is(arg, "--pin")) {
                options.pin = try value(args, &i);
            } else if (is(arg, "--name")) {
                options.name = try value(args, &i);
            } else if (is(arg, "--code")) {
                options.code_only = true;
            } else if (is(arg, "--ticket")) {
                options.ticket = true;
            } else if (is(arg, "--dht")) {
                options.dht = true;
            } else if (is(arg, "--nearby")) {
                options.nearby = true;
            } else if (is(arg, "--text")) {
                options.text = try value(args, &i);
            } else if (is(arg, "--mailbox")) {
                options.mailbox = try value(args, &i);
            } else if (is(arg, "--iroh-relay")) {
                options.iroh_relay = try value(args, &i);
            } else if (is(arg, "--transit")) {
                options.relay = try value(args, &i);
            } else if (std.mem.startsWith(u8, arg, "-") and arg.len > 1) {
                return error.Usage;
            } else {
                try operands.append(arena, arg);
            }
        }

        options.operands = operands.items;
        const has_path = options.operands.len != 0;
        const has_text = options.text != null;
        for (options.operands) |operand| {
            const streams = std.mem.eql(u8, operand, "-");
            const code_only = options.command == .send and options.operands.len == 1 and
                options.to == null and !options.ticket and !options.dht and !options.verify;
            if (streams and !code_only) {
                return error.Usage;
            }
        }
        if (options.command == .send and has_path == has_text) {
            return error.Usage;
        }
        if (options.command == .receive and (has_text or options.operands.len > 1)) {
            return error.Usage;
        }
        if (options.command == .pair and (has_text or options.operands.len > 1)) {
            return error.Usage;
        }
        if (options.command == .contacts and has_text) {
            return error.Usage;
        }
        // SECURITY: the inbox only takes what a contact was allowed, so `--yes` means nothing.
        if (options.command == .inbox and options.yes) {
            return error.Usage;
        }
        const bare = options.command == .nearby or options.command == .doctor or
            options.command == .inbox or options.command == .version;
        if (bare and (has_text or has_path)) {
            return error.Usage;
        }
        const transfers = options.command == .send or options.command == .receive;
        const takes_code = transfers and options.to == null and !options.nearby;
        if (options.code_only and !takes_code) {
            return error.Usage;
        }
        const alone = options.command == .send and options.to == null and !options.code_only;
        if ((options.ticket or options.dht) and (!alone or options.ticket == options.dht)) {
            return error.Usage;
        }
        if (options.to != null and options.command != .send) {
            return error.Usage;
        }
        if (options.pipes() and (options.command != .receive or options.nearby)) {
            return error.Usage;
        }
        if (options.nearby and (options.command != .receive or has_path)) {
            return error.Usage;
        }

        if (options.no_relay and options.iroh_relay != null) {
            return error.Usage;
        }

        if (options.pin != null and options.to == null and !options.nearby) {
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
