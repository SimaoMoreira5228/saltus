const std = @import("std");

const disk = @import("../transfer/disk.zig");
const Meter = @import("../transfer/meter.zig").Meter;
const sessions = @import("../wormhole/session.zig");
const discovery = @import("discovery.zig");
const protocol = @import("protocol.zig");
const server_module = @import("server.zig");
const tls = @import("tls.zig");

const Io = std.Io;
const Exchange = server_module.Exchange;
const Sha256 = std.crypto.hash.sha2.Sha256;

const max_files = 10_000;
const token_length = 32;

pub const Options = struct {
    alias: []const u8,
    directory: []const u8,
    replace: bool,
};

const Pending = struct {
    file: protocol.File,
    token: [token_length]u8,
    done: bool = false,
};

const Session = struct {
    id: [token_length]u8,
    sender: Io.net.IpAddress,
    files: []Pending,
    remaining: usize,
    total: u64,
    received: u64 = 0,
};

// NOTE: `prompt` prints the offer and says whether the user takes it.
pub fn run(
    io: Io,
    arena: std.mem.Allocator,
    options: Options,
    prompt: anytype,
    meter: *Meter,
) !void {
    const identity = try arena.create(tls.Identity);
    try identity.generate();
    defer identity.deinit();

    try Io.Dir.cwd().createDirPath(io, options.directory);
    var destination: disk.Destination = try .open(
        try arena.dupeSentinel(u8, options.directory, 0),
        options.replace,
    );
    defer destination.close();

    var server: server_module.Server = try .listen(io, arena, identity, protocol.port);
    defer server.deinit();

    var advertising = try io.concurrent(
        discovery.advertise,
        .{ io, identity, options.alias, server.port() },
    );
    defer _ = advertising.cancel(io) catch {};

    std.log.info("visible as \"{s}\" on port {d}", .{ options.alias, server.port() });

    var receiver: Receiver(@TypeOf(prompt)) = .{
        .io = io,
        .arena = arena,
        .info = try protocol.stringify(
            arena,
            protocol.Device.ours(options.alias, &identity.fingerprint, server.port()),
        ),
        .destination = &destination,
        .prompt = prompt,
        .meter = meter,
    };
    errdefer if (receiver.session != null) {
        meter.end();
    };

    while (!receiver.finished) {
        try server.serve(&receiver);
    }
}

fn Receiver(comptime Prompt: type) type {
    return struct {
        io: Io,
        arena: std.mem.Allocator,
        info: []const u8,
        destination: *disk.Destination,
        prompt: Prompt,
        meter: *Meter,
        session: ?Session = null,
        finished: bool = false,

        const Self = @This();

        pub fn handle(receiver: *Self, exchange: *Exchange) !void {
            const target = exchange.request.head.target;
            const path = target[0 .. std.mem.indexOfScalar(u8, target, '?') orelse target.len];

            if (std.mem.eql(u8, path, protocol.prepare_route)) {
                return receiver.prepare(exchange);
            }
            if (std.mem.eql(u8, path, protocol.upload_route)) {
                return receiver.upload(exchange);
            }
            if (std.mem.eql(u8, path, protocol.cancel_route)) {
                return receiver.cancel(exchange);
            }

            const known = std.mem.eql(u8, path, protocol.info_route) or
                std.mem.eql(u8, path, protocol.register_route);
            if (known) {
                return exchange.reply(.ok, receiver.info);
            }
            try exchange.reply(.not_found, "{}");
        }

        fn prepare(receiver: *Self, exchange: *Exchange) !void {
            if (receiver.session != null) {
                return exchange.reply(.conflict, "{}");
            }

            var buffer: [4096]u8 = undefined;
            const body = exchange.request.readerExpectContinue(&buffer) catch return;
            const json = body.allocRemaining(receiver.arena, .limited(protocol.max_json)) catch {
                return;
            };
            const request = protocol.parse(protocol.PrepareRequest, receiver.arena, json) catch {
                return exchange.reply(.bad_request, "{}");
            };

            const offered = request.files.map.values();
            var total: u64 = 0;
            for (offered) |file| {
                total = std.math.add(u64, total, file.size) catch {
                    return exchange.reply(.bad_request, "{}");
                };
            }
            if (offered.len == 0 or offered.len > max_files) {
                return exchange.reply(.bad_request, "{}");
            }

            // NOTE: LocalSend sends a message as one text file whose preview is the whole text.
            const first = offered[0];
            const message = offered.len == 1 and std.mem.startsWith(u8, first.fileType, "text/") and
                first.preview != null and first.preview.?.len == first.size;

            if (!try receiver.prompt.accept(request.info.alias, offered, total, message)) {
                try exchange.reply(.forbidden, "{}");
                return error.Rejected;
            }
            if (message) {
                try exchange.reply(.no_content, "");
                receiver.finished = true;
                return;
            }

            var session: Session = .{
                .id = randomToken(receiver.io),
                .sender = exchange.address,
                .files = try receiver.arena.alloc(Pending, offered.len),
                .remaining = offered.len,
                .total = total,
            };
            var response: protocol.PrepareResponse = .{
                .sessionId = &session.id,
                .files = .{},
            };
            for (session.files, offered) |*pending, file| {
                pending.* = .{ .file = file, .token = randomToken(receiver.io) };
                try response.files.map.put(receiver.arena, file.id, &pending.token);
            }

            try exchange.reply(.ok, try protocol.stringify(receiver.arena, response));
            receiver.session = session;
            receiver.meter.begin("receiving", total, null);
        }

        fn upload(receiver: *Self, exchange: *Exchange) !void {
            const pending = receiver.authorize(exchange) orelse {
                return exchange.reply(.forbidden, "{}");
            };
            const size = pending.file.size;
            if (exchange.request.head.content_length) |length| {
                if (length != size) {
                    return exchange.reply(.bad_request, "{}");
                }
            }

            const name = try receiver.arena.dupeSentinel(u8, pending.file.fileName, 0);
            receiver.destination.beginFile(name) catch |err| {
                return fail(exchange, .internal_server_error, err);
            };

            const session = &receiver.session.?;
            var buffer: [4096]u8 = undefined;
            const body = exchange.request.readerExpectContinue(&buffer) catch return;
            var hasher: ?Sha256 = if (pending.file.sha256 != null) .init(.{}) else null;
            receiver.write(body, size, session.received, &hasher) catch |err| {
                return fail(exchange, .internal_server_error, err);
            };

            if (hasher) |*computed| {
                const digest = std.fmt.bytesToHex(computed.finalResult(), .lower);
                if (!std.ascii.eqlIgnoreCase(pending.file.sha256.?, &digest)) {
                    return fail(exchange, .unprocessable_entity, error.ChecksumMismatch);
                }
            }
            receiver.destination.commit() catch |err| {
                return fail(exchange, .internal_server_error, err);
            };

            pending.done = true;
            session.received += size;
            session.remaining -= 1;
            if (session.remaining == 0) {
                receiver.meter.end();
                receiver.session = null;
                receiver.finished = true;
            }
            try exchange.reply(.ok, "");
        }

        fn fail(exchange: *Exchange, status: std.http.Status, cause: anyerror) !void {
            exchange.reply(status, "{}") catch |err| {
                std.log.debug("could not report the failure: {t}", .{err});
            };
            return cause;
        }

        // SECURITY: the sender never gets to write more than the size the user agreed to.
        fn write(
            receiver: *Self,
            body: *Io.Reader,
            size: u64,
            before: u64,
            hasher: *?Sha256,
        ) !void {
            var received: u64 = 0;
            while (received < size) {
                const data = try body.peekGreedy(1);
                const chunk = data[0..@intCast(@min(data.len, size - received))];
                try receiver.destination.writeAll(chunk);
                if (hasher.*) |*computed| {
                    computed.update(chunk);
                }
                body.toss(chunk.len);

                received += chunk.len;
                receiver.meter.update(before + received);
            }
        }

        // SECURITY: an upload needs the session, the file's token and the address that asked.
        fn authorize(receiver: *Self, exchange: *const Exchange) ?*Pending {
            const session = &(receiver.session orelse return null);
            const target = exchange.request.head.target;
            const id = protocol.queryValue(target, "sessionId") orelse return null;
            const file_id = protocol.queryValue(target, "fileId") orelse return null;
            const token = protocol.queryValue(target, "token") orelse return null;
            if (!std.mem.eql(u8, id, &session.id) or !sameHost(exchange.address, session.sender)) {
                return null;
            }

            for (session.files) |*pending| {
                if (std.mem.eql(u8, pending.file.id, file_id)) {
                    const valid = !pending.done and token.len == token_length and
                        std.crypto.timing_safe.eql(
                            [token_length]u8,
                            token[0..token_length].*,
                            pending.token,
                        );
                    return if (valid) pending else null;
                }
            }
            return null;
        }

        fn cancel(receiver: *Self, exchange: *Exchange) !void {
            const session = receiver.session orelse return exchange.reply(.ok, "");
            const id = protocol.queryValue(exchange.request.head.target, "sessionId") orelse "";
            if (!std.mem.eql(u8, id, &session.id) or !sameHost(exchange.address, session.sender)) {
                return exchange.reply(.forbidden, "{}");
            }

            try exchange.reply(.ok, "");
            return error.PeerCanceled;
        }
    };
}

fn randomToken(io: Io) [token_length]u8 {
    var bytes: [token_length / 2]u8 = undefined;
    io.random(&bytes);
    return std.fmt.bytesToHex(bytes, .lower);
}

fn sameHost(a: Io.net.IpAddress, b: Io.net.IpAddress) bool {
    var other = b;
    other.setPort(a.getPort());
    return a.eql(&other);
}
