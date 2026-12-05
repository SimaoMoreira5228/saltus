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
const max_wrong_pins = 3;

pub const Options = struct {
    alias: []const u8,
    directory: []const u8,
    replace: bool,
    pin: ?[]const u8 = null,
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
pub fn Listener(comptime Prompt: type) type {
    return struct {
        io: Io,
        arena: std.mem.Allocator,
        identity: *tls.Identity,
        server: server_module.Server,
        advertising: Io.Future(anyerror!void),
        destination: disk.Destination,
        info: []const u8,
        prompt: Prompt,
        meter: *Meter,
        session: ?Session,
        finished: bool,
        pin: ?[]const u8,
        wrong_pins: u8,

        const Self = @This();

        // NOTE: `listener` must not move until `close`.
        pub fn open(
            listener: *Self,
            io: Io,
            arena: std.mem.Allocator,
            options: Options,
            prompt: Prompt,
            meter: *Meter,
        ) !void {
            listener.io = io;
            listener.arena = arena;
            listener.prompt = prompt;
            listener.meter = meter;
            listener.session = null;
            listener.finished = false;
            listener.pin = options.pin;
            listener.wrong_pins = 0;

            listener.identity = try arena.create(tls.Identity);
            try listener.identity.generate();
            errdefer listener.identity.deinit();

            try Io.Dir.cwd().createDirPath(io, options.directory);
            listener.destination = try .open(
                try arena.dupeSentinel(u8, options.directory, 0),
                options.replace,
            );
            errdefer listener.destination.close();

            listener.server = try .listen(io, arena, listener.identity, protocol.port);
            errdefer listener.server.deinit();

            const port = listener.server.port();
            listener.info = try protocol.stringify(
                arena,
                protocol.Device.ours(options.alias, &listener.identity.fingerprint, port),
            );
            listener.advertising = try io.concurrent(
                discovery.advertise,
                .{ io, listener.identity, options.alias, port },
            );

            std.log.info("visible as \"{s}\" on port {d}", .{ options.alias, port });
        }

        pub fn close(listener: *Self) void {
            listener.advertising.cancel(listener.io) catch |err| {
                if (err != error.Canceled) {
                    std.log.debug("could not advertise: {t}", .{err});
                }
            };
            listener.server.deinit();
            listener.destination.close();
            listener.identity.deinit();
        }

        // NOTE: returns after one transfer; after `error.Rejected` it may be called again.
        pub fn serve(listener: *Self) anyerror!void {
            errdefer if (listener.session != null) {
                listener.meter.end();
            };

            while (!listener.finished) {
                try listener.server.serve(listener);
            }
        }

        pub fn handle(listener: *Self, exchange: *Exchange) !void {
            const target = exchange.request.head.target;
            const path = target[0 .. std.mem.indexOfScalar(u8, target, '?') orelse target.len];

            if (std.mem.eql(u8, path, protocol.prepare_route)) {
                return listener.prepare(exchange);
            }
            if (std.mem.eql(u8, path, protocol.upload_route)) {
                return listener.upload(exchange);
            }
            if (std.mem.eql(u8, path, protocol.cancel_route)) {
                return listener.cancel(exchange);
            }

            const known = std.mem.eql(u8, path, protocol.info_route) or
                std.mem.eql(u8, path, protocol.register_route);
            if (known) {
                return exchange.reply(.ok, listener.info);
            }
            try exchange.reply(.not_found, "{}");
        }

        // SECURITY: a PIN is short, so a few wrong guesses end the guessing for everyone.
        fn refusal(listener: *Self, target: []const u8) ?std.http.Status {
            const pin = listener.pin orelse return null;
            if (listener.wrong_pins >= max_wrong_pins) {
                return .too_many_requests;
            }

            const matches = protocol.matchesPin(target, pin) orelse return .unauthorized;
            if (matches) {
                return null;
            }
            listener.wrong_pins += 1;
            return .unauthorized;
        }

        fn prepare(listener: *Self, exchange: *Exchange) !void {
            if (listener.session != null) {
                return exchange.reply(.conflict, "{}");
            }
            if (listener.refusal(exchange.request.head.target)) |status| {
                return exchange.reply(status, "{}");
            }

            var buffer: [4096]u8 = undefined;
            const body = exchange.request.readerExpectContinue(&buffer) catch return;
            const json = body.allocRemaining(listener.arena, .limited(protocol.max_json)) catch {
                return;
            };
            const request = protocol.parse(protocol.PrepareRequest, listener.arena, json) catch {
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

            if (!try listener.prompt.accept(request.info.alias, offered, total, message)) {
                try exchange.reply(.forbidden, "{}");
                return error.Rejected;
            }
            if (message) {
                try exchange.reply(.no_content, "");
                listener.finished = true;
                return;
            }

            var session: Session = .{
                .id = randomToken(listener.io),
                .sender = exchange.address,
                .files = try listener.arena.alloc(Pending, offered.len),
                .remaining = offered.len,
                .total = total,
            };
            var response: protocol.PrepareResponse = .{
                .sessionId = &session.id,
                .files = .{},
            };
            for (session.files, offered) |*pending, file| {
                pending.* = .{ .file = file, .token = randomToken(listener.io) };
                try response.files.map.put(listener.arena, file.id, &pending.token);
            }

            try exchange.reply(.ok, try protocol.stringify(listener.arena, response));
            listener.session = session;
            listener.meter.begin("receiving", total, null);
        }

        fn upload(listener: *Self, exchange: *Exchange) !void {
            const pending = listener.authorize(exchange) orelse {
                return exchange.reply(.forbidden, "{}");
            };
            const size = pending.file.size;
            if (exchange.request.head.content_length) |length| {
                if (length != size) {
                    return exchange.reply(.bad_request, "{}");
                }
            }

            const name = try listener.arena.dupeSentinel(u8, pending.file.fileName, 0);
            listener.destination.beginFile(name) catch |err| {
                return fail(exchange, .internal_server_error, err);
            };

            const session = &listener.session.?;
            var buffer: [4096]u8 = undefined;
            const body = exchange.request.readerExpectContinue(&buffer) catch return;
            var hasher: ?Sha256 = if (pending.file.sha256 != null) .init(.{}) else null;
            listener.write(body, size, session.received, &hasher) catch |err| {
                return fail(exchange, .internal_server_error, err);
            };

            if (hasher) |*computed| {
                const digest = std.fmt.bytesToHex(computed.finalResult(), .lower);
                if (!std.ascii.eqlIgnoreCase(pending.file.sha256.?, &digest)) {
                    return fail(exchange, .unprocessable_entity, error.ChecksumMismatch);
                }
            }
            listener.destination.commit() catch |err| {
                return fail(exchange, .internal_server_error, err);
            };

            pending.done = true;
            session.received += size;
            session.remaining -= 1;
            if (session.remaining == 0) {
                listener.meter.end();
                listener.session = null;
                listener.finished = true;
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
            listener: *Self,
            body: *Io.Reader,
            size: u64,
            before: u64,
            hasher: *?Sha256,
        ) !void {
            var received: u64 = 0;
            while (received < size) {
                const data = try body.peekGreedy(1);
                const chunk = data[0..@intCast(@min(data.len, size - received))];
                try listener.destination.writeAll(chunk);
                if (hasher.*) |*computed| {
                    computed.update(chunk);
                }
                body.toss(chunk.len);

                received += chunk.len;
                listener.meter.update(before + received);
            }
        }

        // SECURITY: an upload needs the session, the file's token and the address that asked.
        fn authorize(listener: *Self, exchange: *const Exchange) ?*Pending {
            const session = &(listener.session orelse return null);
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

        fn cancel(listener: *Self, exchange: *Exchange) !void {
            const session = listener.session orelse return exchange.reply(.ok, "");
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
