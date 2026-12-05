const std = @import("std");

const tls = @import("tls.zig");

pub const port = 53317;
pub const multicast_group = [4]u8{ 224, 0, 0, 167 };
pub const version = "2.1";

pub const info_route = "/api/localsend/v2/info";
pub const register_route = "/api/localsend/v2/register";
pub const prepare_route = "/api/localsend/v2/prepare-upload";
pub const upload_route = "/api/localsend/v2/upload";
pub const cancel_route = "/api/localsend/v2/cancel";

pub const max_json = 4 * 1024 * 1024;

pub const Device = struct {
    alias: []const u8,
    version: []const u8 = version,
    deviceModel: ?[]const u8 = null,
    deviceType: ?[]const u8 = null,
    fingerprint: []const u8 = "",
    port: ?u16 = null,
    protocol: ?[]const u8 = null,
    download: bool = false,
    announce: ?bool = null,

    pub fn ours(alias: []const u8, fingerprint: *const tls.Fingerprint, listening_port: u16) Device {
        return .{
            .alias = alias,
            .deviceType = "headless",
            .fingerprint = fingerprint,
            .port = listening_port,
            .protocol = "https",
        };
    }
};

pub const File = struct {
    id: []const u8,
    fileName: []const u8,
    size: u64,
    fileType: []const u8,
    sha256: ?[]const u8 = null,
    preview: ?[]const u8 = null,
};

pub const PrepareRequest = struct {
    info: Device,
    files: std.json.ArrayHashMap(File),
};

pub const PrepareResponse = struct {
    sessionId: []const u8,
    files: std.json.ArrayHashMap([]const u8),
};

pub fn parse(comptime T: type, arena: std.mem.Allocator, json: []const u8) !T {
    return std.json.parseFromSliceLeaky(T, arena, json, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    });
}

pub fn stringify(arena: std.mem.Allocator, value: anytype) ![]const u8 {
    return std.json.Stringify.valueAlloc(arena, value, .{ .emit_null_optional_fields = false });
}

pub fn withPin(arena: std.mem.Allocator, route: []const u8, pin: []const u8) ![]const u8 {
    var target: std.Io.Writer.Allocating = .init(arena);
    try target.writer.print("{s}?pin=", .{route});
    try std.Uri.Component.percentEncode(&target.writer, pin, unreserved);
    return target.written();
}

// NOTE: LocalSend encodes a PIN as a form value, where a space may also be a plus.
pub fn matchesPin(target: []const u8, pin: []const u8) ?bool {
    const given = queryValue(target, "pin") orelse return null;
    var buffer: [256]u8 = undefined;
    if (given.len > buffer.len) {
        return false;
    }

    const copy = buffer[0..given.len];
    @memcpy(copy, given);
    std.mem.replaceScalar(u8, copy, '+', ' ');
    return std.mem.eql(u8, std.Uri.percentDecodeInPlace(copy), pin);
}

fn unreserved(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or std.mem.indexOfScalar(u8, "-._~", byte) != null;
}

// NOTE: values come back as sent; only a PIN is ever encoded, and `matchesPin` decodes it.
pub fn queryValue(target: []const u8, name: []const u8) ?[]const u8 {
    const start = std.mem.indexOfScalar(u8, target, '?') orelse return null;
    var pairs = std.mem.splitScalar(u8, target[start + 1 ..], '&');
    while (pairs.next()) |pair| {
        const equals = std.mem.indexOfScalar(u8, pair, '=') orelse continue;
        if (std.mem.eql(u8, pair[0..equals], name)) {
            return pair[equals + 1 ..];
        }
    }

    return null;
}

test "a PIN survives the query it travels in" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    const target = try withPin(arena.allocator(), prepare_route, "a b&+%1");
    try std.testing.expectEqual(true, matchesPin(target, "a b&+%1"));
    try std.testing.expectEqual(false, matchesPin(target, "a b"));
    try std.testing.expectEqual(true, matchesPin("/x?pin=a+b", "a b"));
    try std.testing.expectEqual(null, matchesPin(prepare_route, "1234"));
}
