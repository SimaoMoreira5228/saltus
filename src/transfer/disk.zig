const std = @import("std");

const bale = @import("bale");

const Meter = @import("meter.zig").Meter;

const Io = std.Io;

pub const Directory = struct {
    zip_path: [:0]const u8,
    zip_size: u64,
    bytes: u64,
    files: u64,
};

pub fn temporaryZipPath(io: Io, arena: std.mem.Allocator, directory: []const u8) ![:0]const u8 {
    var random: [8]u8 = undefined;
    io.random(&random);

    const name = try std.fmt.allocPrint(arena, ".saltus-{x}.zip", .{&random});
    const path = try std.fs.path.join(arena, &.{ directory, name });
    return arena.dupeSentinel(u8, path, 0);
}

pub fn packDirectory(
    io: Io,
    arena: std.mem.Allocator,
    path: []const u8,
    temporary_directory: []const u8,
    meter: *Meter,
) !Directory {
    const input: bale.bale_input = .{
        .path = (try arena.dupeSentinel(u8, path, 0)).ptr,
        .name = "",
    };
    const zip_path = try temporaryZipPath(io, arena, temporary_directory);

    var failure: bale.bale_error = undefined;
    var pack: ?*bale.bale_pack = null;
    try check(bale.bale_pack_zip_start(&input, 1, zip_path, null, &pack, &failure), &failure);
    defer bale.bale_pack_destroy(pack);

    meter.begin("zipping", 0, null);
    errdefer meter.end();
    var done = false;
    while (!done) {
        try check(bale.bale_pack_step(pack, &done, &failure), &failure);
        const stepped = bale.bale_pack_get_progress(pack);
        meter.total = stepped.total_bytes;
        meter.update(stepped.bytes);
    }
    meter.end();

    for (0..bale.bale_pack_skipped_count(pack)) |i| {
        const skipped = bale.bale_pack_skipped_at(pack, i);
        std.log.warn("skipped {s}: {s}", .{ skipped.path, skipped.reason });
    }

    const progress = bale.bale_pack_get_progress(pack);
    return .{
        .zip_path = zip_path,
        .zip_size = progress.output_bytes,
        .bytes = progress.total_bytes,
        .files = progress.total_files,
    };
}

// SECURITY: every name a peer chose reaches the file system through bale's extract rules.
pub const Destination = struct {
    handle: ?*bale.bale_destination,

    pub fn open(directory: [:0]const u8, replace: bool) !Destination {
        const policy = extractPolicy(replace);
        var failure: bale.bale_error = undefined;
        var handle: ?*bale.bale_destination = null;
        try check(bale.bale_destination_open(directory, &policy, &handle, &failure), &failure);
        return .{ .handle = handle };
    }

    pub fn close(destination: *Destination) void {
        bale.bale_destination_destroy(destination.handle);
    }

    pub fn beginFile(destination: *Destination, name: [:0]const u8) !void {
        try destination.begin(name, bale.BALE_ENTRY_FILE);
    }

    pub fn createDirectory(destination: *Destination, name: [:0]const u8) !void {
        try destination.begin(name, bale.BALE_ENTRY_DIRECTORY);
        try destination.commit();
    }

    pub fn writeAll(destination: *Destination, data: []const u8) !void {
        var failure: bale.bale_error = undefined;
        const status = bale.bale_destination_write(destination.handle, data.ptr, data.len, &failure);
        try check(status, &failure);
    }

    pub fn commit(destination: *Destination) !void {
        var failure: bale.bale_error = undefined;
        try check(bale.bale_destination_commit(destination.handle, &failure), &failure);
    }

    fn begin(destination: *Destination, name: [:0]const u8, kind: c_int) !void {
        var entry = std.mem.zeroes(bale.bale_entry);
        entry.path = name.ptr;
        entry.kind = @intCast(kind);

        var failure: bale.bale_error = undefined;
        try check(bale.bale_destination_begin(destination.handle, &entry, &failure), &failure);
    }
};

pub fn extractPolicy(replace: bool) bale.bale_extract_policy {
    var policy = std.mem.zeroes(bale.bale_extract_policy);
    policy.overwrite = if (replace) bale.BALE_OVERWRITE_REPLACE else bale.BALE_OVERWRITE_NEVER;
    policy.symlinks = bale.BALE_SYMLINKS_SKIP;
    return policy;
}

pub fn extractZip(
    zip_path: [:0]const u8,
    destination: [:0]const u8,
    max_bytes: u64,
    replace: bool,
) !void {
    var limits = std.mem.zeroes(bale.bale_limits);
    // NOTE: zero selects bale's default limit, so an empty offer still has to bound the total.
    limits.max_total_bytes = @max(max_bytes, 1);

    var failure: bale.bale_error = undefined;
    var zip: ?*bale.bale_zip = null;
    try check(bale.bale_zip_open(zip_path, &limits, &zip, &failure), &failure);
    defer bale.bale_zip_destroy(zip);

    var policy = extractPolicy(replace);
    policy.limits = limits;
    try check(bale.bale_zip_extract_start(zip, destination, &policy, &failure), &failure);

    var done = false;
    while (!done) {
        try check(bale.bale_zip_extract_step(zip, &done, &failure), &failure);
    }
}

pub fn check(status: anytype, failure: *const bale.bale_error) !void {
    if (status == bale.BALE_OK) {
        return;
    }

    std.log.err("{s}", .{failure.message});
    return error.BaleFailed;
}

// SECURITY: an offered name is a single path component; bale then applies the rest of its rules.
pub fn entryName(arena: std.mem.Allocator, name: []const u8) ![:0]const u8 {
    const reserved = std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..");
    if (name.len == 0 or reserved or std.mem.indexOfAny(u8, name, "/\\\x00") != null) {
        return error.UnsafeName;
    }

    return arena.dupeSentinel(u8, name, 0);
}

test "offered names stay inside the destination" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    for ([_][]const u8{ "", ".", "..", "../x", "a/b", "a\\b", "/etc" }) |name| {
        try std.testing.expectError(error.UnsafeName, entryName(arena.allocator(), name));
    }
    try std.testing.expectEqualStrings("..foto.jpg", try entryName(arena.allocator(), "..foto.jpg"));
}
