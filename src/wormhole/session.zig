const std = @import("std");

const codes = @import("code.zig");
const iroh = @import("iroh.zig");
const keys = @import("keys.zig");
const mailboxes = @import("mailbox.zig");
const Spake2 = @import("spake2.zig").Spake2;
const transit = @import("transit.zig");

pub const app_id = "lothar.com/wormhole/text-or-file-xfer";
pub const public_mailbox = "ws://relay.magic-wormhole.io:4000/v1";

const chunks_payload = "bale-chunks-v1";
const stream_payload = "stream-v1";
const iroh_transport = "iroh";

pub const FileOffer = struct {
    filename: []const u8,
    filesize: u64,
};

pub const DirectoryOffer = struct {
    mode: []const u8,
    dirname: []const u8,
    zipsize: u64,
    numbytes: u64,
    numfiles: u64,
};

pub const BaleOffer = struct {
    names: []const []const u8,
    entries: u64,
    bytes: u64,
};

pub const StreamOffer = struct {
    name: []const u8,
};

pub const Offer = struct {
    bale: ?BaleOffer = null,
    stream: ?StreamOffer = null,
    message: ?[]const u8 = null,
    file: ?FileOffer = null,
    directory: ?DirectoryOffer = null,
};

pub const Answer = struct {
    message_ack: ?[]const u8 = null,
    file_ack: ?[]const u8 = null,
};

const Version = struct {
    app_versions: struct {
        saltus: ?u32 = null,
        payload: []const []const u8 = &.{},
        transports: []const []const u8 = &.{},
    } = .{},

    fn takesChunks(version: Version) bool {
        if (version.app_versions.saltus == null) {
            return false;
        }

        return listed(version.app_versions.payload, chunks_payload);
    }

    fn takesStream(version: Version) bool {
        return version.app_versions.saltus != null and
            listed(version.app_versions.payload, stream_payload);
    }

    fn takesIroh(version: Version) bool {
        return iroh.enabled and listed(version.app_versions.transports, iroh_transport);
    }

    fn listed(names: []const []const u8, wanted: []const u8) bool {
        for (names) |name| {
            if (std.mem.eql(u8, name, wanted)) {
                return true;
            }
        }

        return false;
    }
};

pub const Pairing = struct {
    name: []const u8,
    id: []const u8,
};

pub const Message = struct {
    pair: ?Pairing = null,
    offer: ?Offer = null,
    answer: ?Answer = null,
    transit: ?transit.Info = null,
    @"error": ?[]const u8 = null,
};

pub const Session = struct {
    io: std.Io,
    arena: std.mem.Allocator,
    mailbox: mailboxes.Mailbox,
    nameplate: []const u8,
    code: []const u8,
    key: keys.Key,
    sent: u32,
    received: u32,
    mood: mailboxes.Mood,
    takes_chunks: bool,
    peer_takes_chunks: bool,
    peer_takes_stream: bool,
    peer_takes_iroh: bool,

    // NOTE: `session` must not move until `close`, for `create` and `join` alike.
    pub fn create(
        session: *Session,
        io: std.Io,
        arena: std.mem.Allocator,
        url: []const u8,
        word_count: usize,
    ) !void {
        try session.start(io, arena, url);
        errdefer session.close();

        session.nameplate = try session.mailbox.allocate();
        session.code = try codes.generate(io, arena, session.nameplate, word_count);
        try session.mailbox.join(session.nameplate);
    }

    pub fn join(
        session: *Session,
        io: std.Io,
        arena: std.mem.Allocator,
        url: []const u8,
        code: []const u8,
    ) !void {
        const nameplate = try codes.nameplate(code);
        try session.start(io, arena, url);
        errdefer session.close();

        session.nameplate = nameplate;
        session.code = code;
        try session.mailbox.join(nameplate);
    }

    pub fn establish(session: *Session) !void {
        const spake = Spake2.start(session.io, session.code, app_id);
        const pake = try std.fmt.allocPrint(
            session.arena,
            "{{\"pake_v1\":\"{x}\"}}",
            .{&spake.message},
        );
        try session.mailbox.add("pake", try session.hex(pake));

        const theirs = try session.mailbox.take("pake");
        try session.mailbox.release(session.nameplate);

        const Pake = struct { pake_v1: []const u8 };
        const body = try session.parse(Pake, try session.unhex(theirs.body));
        session.key = try spake.finish(try session.unhex(body.pake_v1));

        const ours: Version = .{
            .app_versions = .{
                .saltus = 1,
                .payload = if (session.takes_chunks)
                    &.{ chunks_payload, stream_payload }
                else
                    &.{stream_payload},
                .transports = if (iroh.enabled) &.{iroh_transport} else &.{},
            },
        };
        const advertised = try std.json.Stringify.valueAlloc(session.arena, ours, .{});
        try session.sendPhase("version", advertised);

        const theirs_version = session.receivePhase("version") catch |err| {
            if (err == error.DecryptionFailed) {
                session.mood = .scary;
                return error.WrongCode;
            }
            return err;
        };
        const version = try session.parse(Version, theirs_version);
        session.peer_takes_chunks = version.takesChunks();
        session.peer_takes_stream = version.takesStream();
        session.peer_takes_iroh = version.takesIroh();
    }

    pub fn send(session: *Session, message: anytype) !void {
        const json = try std.json.Stringify.valueAlloc(
            session.arena,
            message,
            .{ .emit_null_optional_fields = false },
        );

        var phase: [10]u8 = undefined;
        try session.sendPhase(std.fmt.bufPrint(&phase, "{d}", .{session.sent}) catch unreachable, json);
        session.sent += 1;
    }

    pub fn receive(session: *Session) !Message {
        var phase: [10]u8 = undefined;
        const name = std.fmt.bufPrint(&phase, "{d}", .{session.received}) catch unreachable;
        const message = try session.parse(Message, try session.receivePhase(name));
        session.received += 1;

        if (message.@"error") |reason| {
            std.log.err("peer: {f}", .{printable(reason)});
            return error.PeerFailed;
        }

        return message;
    }

    // NOTE: closing the mailbox does not free the nameplate, which the server would keep claimed.
    pub fn abandon(session: *Session) void {
        session.mailbox.release(session.nameplate) catch |err| {
            std.log.debug("could not release the nameplate: {t}", .{err});
        };
        session.mood = .lonely;
    }

    pub fn verifier(session: *const Session) keys.Key {
        return keys.derive(session.key, "wormhole:verifier");
    }

    pub fn transitKey(session: *const Session) keys.Key {
        return keys.derive(session.key, app_id ++ "/transit-key");
    }

    pub fn close(session: *Session) void {
        session.mailbox.close(session.mood);
    }

    fn start(session: *Session, io: std.Io, arena: std.mem.Allocator, url: []const u8) !void {
        session.io = io;
        session.arena = arena;
        session.sent = 0;
        session.received = 0;
        session.mood = .errory;
        session.takes_chunks = true;
        session.peer_takes_chunks = false;
        session.peer_takes_stream = false;
        session.peer_takes_iroh = false;
        try session.mailbox.connect(io, arena, url, app_id);
    }

    fn sendPhase(session: *Session, phase: []const u8, plain: []const u8) !void {
        const key = keys.phaseKey(session.key, &session.mailbox.side, phase);
        var nonce: keys.Nonce = undefined;
        session.io.random(&nonce);

        const sealed = try session.arena.alloc(u8, keys.sealedLength(plain.len));
        keys.seal(sealed, plain, nonce, key);
        try session.mailbox.add(phase, try session.hex(sealed));
    }

    fn receivePhase(session: *Session, phase: []const u8) ![]const u8 {
        const message = try session.mailbox.take(phase);
        const key = keys.phaseKey(session.key, message.side, phase);
        return keys.open(try session.unhex(message.body), key);
    }

    fn parse(session: *Session, comptime T: type, json: []const u8) !T {
        return std.json.parseFromSliceLeaky(T, session.arena, json, .{
            .ignore_unknown_fields = true,
        });
    }

    fn hex(session: *Session, bytes: []const u8) ![]const u8 {
        return std.fmt.allocPrint(session.arena, "{x}", .{bytes});
    }

    fn unhex(session: *Session, text: []const u8) ![]u8 {
        const bytes = try session.arena.alloc(u8, text.len / 2);
        return std.fmt.hexToBytes(bytes, text);
    }
};

// SECURITY: everything the peer names or says goes through this before reaching a terminal.
pub fn printable(text: []const u8) Printable {
    return .{ .text = text };
}

pub const Printable = struct {
    text: []const u8,

    pub fn format(value: Printable, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        const view = std.unicode.Utf8View.init(value.text) catch {
            return writer.print("{f}", .{std.ascii.hexEscape(value.text, .lower)});
        };

        var codepoints = view.iterator();
        while (codepoints.nextCodepointSlice()) |bytes| {
            const codepoint = std.unicode.utf8Decode(bytes) catch unreachable;
            const hidden = switch (codepoint) {
                0...0x1f, 0x7f...0x9f, 0x200e, 0x200f, 0x202a...0x202e, 0x2066...0x2069 => true,
                else => false,
            };
            if (hidden) {
                try writer.print("\\u{{{x}}}", .{codepoint});
            } else {
                try writer.writeAll(bytes);
            }
        }
    }
};

test "peer text cannot drive the terminal" {
    var buffer: [64]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&buffer);
    try writer.print("{f}", .{printable("ação\x1b[31m\u{202e}")});
    try std.testing.expectEqualStrings("ação\\u{1b}[31m\\u{202e}", writer.buffered());
}
