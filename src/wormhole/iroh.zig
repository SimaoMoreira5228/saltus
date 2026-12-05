const std = @import("std");

const options = @import("build_options");
const c = if (options.iroh) @import("iroh") else struct {};

const Io = std.Io;

pub const enabled = options.iroh;
pub const max_address = 4096;

pub const Endpoint = struct {
    handle: *anyopaque,
    reader: Io.Reader,
    writer: Io.Writer,
    read_buffer: [64 * 1024]u8,
    write_buffer: [256]u8,

    // NOTE: with a `secret_key` the endpoint can be found by its public key, without an address.
    pub fn open(
        arena: std.mem.Allocator,
        use_relays: bool,
        secret_key: ?*const [32]u8,
    ) !*Endpoint {
        if (!enabled) {
            return error.IrohUnavailable;
        }

        const endpoint = try arena.create(Endpoint);
        endpoint.handle = c.saltus_iroh_open(use_relays, @ptrCast(secret_key)) orelse return error.IrohUnavailable;
        endpoint.reader = .{
            .vtable = &.{ .stream = read },
            .buffer = &endpoint.read_buffer,
            .seek = 0,
            .end = 0,
        };
        endpoint.writer = .{
            .vtable = &.{ .drain = drain },
            .buffer = &endpoint.write_buffer,
        };
        return endpoint;
    }

    pub fn address(endpoint: *Endpoint, out: []u8) ![]const u8 {
        if (!enabled) {
            unreachable;
        }

        const length = c.saltus_iroh_address(endpoint.raw(), out.ptr, out.len);
        if (length < 0) {
            return error.IrohUnavailable;
        }
        return out[0..@intCast(length)];
    }

    // NOTE: like `connect`, blocks without being an `Io` cancelation point; only `cancel` ends it.
    pub fn accept(endpoint: *Endpoint) !void {
        if (!enabled) {
            unreachable;
        }
        try check(c.saltus_iroh_accept(endpoint.raw()));
    }

    pub fn connect(endpoint: *Endpoint, peer: []const u8) !void {
        if (!enabled) {
            unreachable;
        }
        try check(c.saltus_iroh_connect(endpoint.raw(), peer.ptr, peer.len));
    }

    pub fn remote(endpoint: *Endpoint) ![32]u8 {
        if (!enabled) {
            unreachable;
        }

        var key: [32]u8 = undefined;
        try check(c.saltus_iroh_remote(endpoint.raw(), &key));
        return key;
    }

    pub fn relayed(endpoint: *Endpoint) bool {
        if (!enabled) {
            unreachable;
        }
        return c.saltus_iroh_relayed(endpoint.raw());
    }

    pub fn cancel(endpoint: *Endpoint) void {
        if (!enabled) {
            unreachable;
        }
        c.saltus_iroh_cancel(endpoint.raw());
    }

    pub fn close(endpoint: *Endpoint) void {
        if (!enabled) {
            unreachable;
        }
        c.saltus_iroh_close(endpoint.raw());
    }

    fn raw(endpoint: *const Endpoint) *c.saltus_iroh {
        return @ptrCast(endpoint.handle);
    }

    fn check(result: c_int) error{ Canceled, PeerUnreachable }!void {
        if (!enabled) {
            unreachable;
        }
        if (result == c.SALTUS_IROH_CANCELED) {
            return error.Canceled;
        }
        if (result != 0) {
            return error.PeerUnreachable;
        }
    }

    fn read(reader: *Io.Reader, writer: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        if (!enabled) {
            unreachable;
        }

        const endpoint: *Endpoint = @alignCast(@fieldParentPtr("reader", reader));
        const target = limit.slice(try writer.writableSliceGreedy(1));
        const length = c.saltus_iroh_read(endpoint.raw(), target.ptr, target.len);
        if (length == 0) {
            return error.EndOfStream;
        }
        if (length < 0) {
            return error.ReadFailed;
        }

        writer.advance(@intCast(length));
        return @intCast(length);
    }

    fn drain(writer: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const endpoint: *Endpoint = @alignCast(@fieldParentPtr("writer", writer));
        try endpoint.writeAll(writer.buffered());
        writer.end = 0;

        var written: usize = 0;
        for (data[0 .. data.len - 1]) |bytes| {
            try endpoint.writeAll(bytes);
            written += bytes.len;
        }

        const pattern = data[data.len - 1];
        for (0..splat) |_| {
            try endpoint.writeAll(pattern);
            written += pattern.len;
        }

        return written;
    }

    fn writeAll(endpoint: *Endpoint, bytes: []const u8) Io.Writer.Error!void {
        if (!enabled) {
            unreachable;
        }
        if (bytes.len != 0 and c.saltus_iroh_write(endpoint.raw(), bytes.ptr, bytes.len) != 0) {
            return error.WriteFailed;
        }
    }
};
