const std = @import("std");

const bale = @import("bale");

const sessions = @import("../wormhole/session.zig");
const Channel = @import("channel.zig").Channel;
const disk = @import("disk.zig");
const messages = @import("message.zig");
const Meter = @import("meter.zig").Meter;

const Io = std.Io;
const Message = messages.Message;

const max_manifest = 256 * 1024 * 1024;
const max_want = 64 * 1024 * 1024;
const max_chunk = 8 * 1024 * 1024;
const stale_state_seconds = 7 * std.time.s_per_day;

pub fn send(
    arena: std.mem.Allocator,
    channel: *Channel,
    path: [:0]const u8,
    name: [:0]const u8,
    meter: *Meter,
) !void {
    const source = try scan(channel.route, path, name, meter);
    defer bale.bale_source_destroy(source);

    const manifest = bale.bale_source_get_manifest(source);
    try messages.send(&channel.outgoing, .manifest, &.{manifest.data[0..manifest.size]});

    const reply: Message = try .receive(&channel.incoming);
    if (reply.kind == .rejected) {
        return error.Rejected;
    }
    if (reply.kind != .want or reply.length > max_want) {
        return error.InvalidMessage;
    }
    const want = try reply.read(&channel.incoming, try arena.alloc(u8, @intCast(reply.length)));

    var failure: bale.bale_error = undefined;
    var wanted: [*c]const bale.bale_chunk_key = null;
    var count: usize = 0;
    const decoded = bale.bale_source_decode_want(
        source,
        want.ptr,
        want.len,
        &wanted,
        &count,
        &failure,
    );
    try disk.check(decoded, &failure);

    var total: u64 = 0;
    for (0..count) |i| {
        total += wanted[i].length;
    }
    meter.begin("sending", total, channel.route);
    errdefer meter.end();

    var sent: u64 = 0;
    for (0..count) |i| {
        var chunk: bale.bale_chunk = undefined;
        try disk.check(bale.bale_source_read(source, &wanted[i], &chunk, &failure), &failure);

        try messages.send(&channel.outgoing, .chunk, &.{
            chunk.header.data[0..chunk.header.size],
            chunk.data.data[0..chunk.data.size],
        });
        sent += wanted[i].length;
        meter.update(sent);
    }
    meter.end();

    const done: Message = try .receive(&channel.incoming);
    if (done.kind != .committed) {
        return error.InvalidMessage;
    }
}

fn scan(
    route: @FieldType(Channel, "route"),
    path: [:0]const u8,
    name: [:0]const u8,
    meter: *Meter,
) !?*bale.bale_source {
    const input: bale.bale_input = .{
        .path = path.ptr,
        .name = name.ptr,
    };
    var options = std.mem.zeroes(bale.bale_transfer_options);
    switch (route) {
        .direct => {
            options.codec = bale.BALE_CODEC_LZ4;
            // NOTE: level zero selects bale's default, which is the far slower LZ4HC.
            options.level = 1;
        },
        .relay => options.codec = bale.BALE_CODEC_ZSTD,
    }

    var failure: bale.bale_error = undefined;
    var scanner: ?*bale.bale_scan = null;
    try disk.check(bale.bale_scan_start(&input, 1, &options, &scanner, &failure), &failure);
    defer bale.bale_scan_destroy(scanner);

    meter.begin("hashing", 0, null);
    errdefer meter.end();
    var done = false;
    while (!done) {
        try disk.check(bale.bale_scan_step(scanner, &done, &failure), &failure);
        const hashed = bale.bale_scan_get_progress(scanner);
        meter.total = hashed.total_bytes;
        meter.update(hashed.bytes);
    }
    meter.end();

    var source: ?*bale.bale_source = null;
    try disk.check(bale.bale_scan_finish(scanner, &source, &failure), &failure);

    for (0..bale.bale_source_skipped_count(source)) |i| {
        const skipped = bale.bale_source_skipped_at(source, i);
        std.log.warn("skipped {s}: {s}", .{ skipped.path, skipped.reason });
    }

    return source;
}

pub const Offered = struct {
    manifest: []const u8,
    names: []const []const u8,
    files: u64,
    bytes: u64,

    pub fn receive(arena: std.mem.Allocator, channel: *Channel) !Offered {
        const message: Message = try .receive(&channel.incoming);
        if (message.kind != .manifest or message.length > max_manifest) {
            return error.InvalidMessage;
        }
        const buffer = try arena.alloc(u8, @intCast(message.length));
        return describe(arena, try message.read(&channel.incoming, buffer));
    }

    // SECURITY: bale validates every path here, before any of them is shown or looked up.
    fn describe(arena: std.mem.Allocator, manifest: []const u8) !Offered {
        var failure: bale.bale_error = undefined;
        var opened: ?*bale.bale_manifest = null;
        const status = bale.bale_manifest_open(
            manifest.ptr,
            manifest.len,
            null,
            &opened,
            &failure,
        );
        try disk.check(status, &failure);
        defer bale.bale_manifest_destroy(opened);

        var names: std.StringArrayHashMapUnmanaged(void) = .empty;
        var files: u64 = 0;
        for (0..bale.bale_manifest_entry_count(opened)) |i| {
            const entry = bale.bale_manifest_entry_at(opened, i).entry;
            if (entry.kind == bale.BALE_ENTRY_FILE) {
                files += 1;
            }

            const path = std.mem.span(entry.path);
            const end = std.mem.indexOfScalar(u8, path, '/') orelse path.len;
            const name = path[0..end];
            if (!names.contains(name)) {
                try names.put(arena, try arena.dupe(u8, name), {});
            }
        }

        return .{
            .manifest = manifest,
            .names = names.keys(),
            .files = files,
            .bytes = bale.bale_manifest_get_totals(opened).bytes,
        };
    }
};

pub fn reject(channel: *Channel) !void {
    try messages.send(&channel.outgoing, .rejected, &.{});
}

pub const Target = struct {
    directory: []const u8,
    state_directory: []const u8,
    replace: bool,
};

pub const Report = struct {
    reused_bytes: u64,
    received_bytes: u64,
};

pub fn accept(
    io: Io,
    arena: std.mem.Allocator,
    channel: *Channel,
    offered: Offered,
    target: Target,
    meter: *Meter,
) !Report {
    try Io.Dir.cwd().createDirPath(io, target.directory);
    try Io.Dir.cwd().createDirPath(io, target.state_directory);
    const state_directory = try arena.dupeSentinel(u8, target.state_directory, 0);

    var failure: bale.bale_error = undefined;
    const pruned = bale.bale_state_prune(state_directory, stale_state_seconds, null, &failure);
    try disk.check(pruned, &failure);

    var receiver: ?*bale.bale_receiver = null;
    const opened = bale.bale_receiver_open(
        state_directory,
        offered.manifest.ptr,
        offered.manifest.len,
        null,
        &receiver,
        &failure,
    );
    try disk.check(opened, &failure);
    defer bale.bale_receiver_destroy(receiver);

    var done = false;
    while (!done) {
        try disk.check(bale.bale_receiver_resume(receiver, &done, &failure), &failure);
    }
    try seed(io, arena, receiver, offered, target.directory);

    var want: bale.bale_bytes = undefined;
    try disk.check(bale.bale_receiver_want(receiver, &want, &failure), &failure);
    const missing = bale.bale_receiver_get_progress(receiver);
    try messages.send(&channel.outgoing, .want, &.{want.data[0..want.size]});

    try fetch(arena, channel, receiver, meter);
    try commit(arena, receiver, target, offered.bytes, meter);
    try messages.send(&channel.outgoing, .committed, &.{});

    return .{
        .reused_bytes = missing.total_chunk_bytes - missing.missing_bytes,
        .received_bytes = missing.missing_bytes,
    };
}

// SECURITY: what is found here shows in `want`, so only the names being written are searched.
fn seed(
    io: Io,
    arena: std.mem.Allocator,
    receiver: ?*bale.bale_receiver,
    offered: Offered,
    directory: []const u8,
) !void {
    var existing: std.ArrayList([*c]const u8) = .empty;
    for (offered.names) |name| {
        const path = try std.fs.path.join(arena, &.{ directory, name });
        _ = Io.Dir.cwd().statFile(io, path, .{ .follow_symlinks = false }) catch continue;
        try existing.append(arena, (try arena.dupeSentinel(u8, path, 0)).ptr);
    }
    if (existing.items.len == 0) {
        return;
    }

    var failure: bale.bale_error = undefined;
    const started = bale.bale_receiver_seed_start(
        receiver,
        existing.items.ptr,
        existing.items.len,
        &failure,
    );
    try disk.check(started, &failure);

    var done = false;
    while (!done) {
        try disk.check(bale.bale_receiver_seed_step(receiver, &done, &failure), &failure);
    }
}

fn fetch(
    arena: std.mem.Allocator,
    channel: *Channel,
    receiver: ?*bale.bale_receiver,
    meter: *Meter,
) !void {
    const missing = bale.bale_receiver_get_progress(receiver);
    var remaining = missing.missing_chunks;
    meter.begin("receiving", missing.missing_bytes, channel.route);
    errdefer meter.end();

    const buffer = try arena.alloc(u8, max_chunk);
    while (remaining != 0) {
        const message: Message = try .receive(&channel.incoming);
        if (message.kind != .chunk) {
            return error.InvalidMessage;
        }
        const chunk = try message.read(&channel.incoming, buffer);

        var failure: bale.bale_error = undefined;
        var outcome: bale.bale_chunk_outcome = undefined;
        const accepted = bale.bale_receiver_accept(
            receiver,
            chunk.ptr,
            chunk.len,
            &outcome,
            &failure,
        );
        try disk.check(accepted, &failure);

        if (outcome != bale.BALE_CHUNK_STORED) {
            return error.InvalidMessage;
        }
        remaining -= 1;
        meter.update(missing.missing_bytes - bale.bale_receiver_get_progress(receiver).missing_bytes);
    }
    meter.end();
}

fn commit(
    arena: std.mem.Allocator,
    receiver: ?*bale.bale_receiver,
    target: Target,
    total: u64,
    meter: *Meter,
) !void {
    const policy = disk.extractPolicy(target.replace);
    const directory = try arena.dupeSentinel(u8, target.directory, 0);

    var failure: bale.bale_error = undefined;
    const started = bale.bale_receiver_commit_start(receiver, directory, &policy, &failure);
    try disk.check(started, &failure);

    meter.begin("writing", total, null);
    errdefer meter.end();
    var done = false;
    while (!done) {
        try disk.check(bale.bale_receiver_commit_step(receiver, &done, &failure), &failure);
        meter.update(bale.bale_receiver_get_commit_progress(receiver).bytes);
    }
    meter.end();
}
