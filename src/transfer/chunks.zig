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

// NOTE: content-defined cuts survive inserted bytes, so they pay off when the receiver is likely to
// hold an earlier version. They hash at about half the speed of fixed ones.
pub const Chunking = enum(u32) {
    fixed = bale.BALE_CHUNKING_FIXED,
    content_defined = bale.BALE_CHUNKING_CONTENT_DEFINED,
};

pub fn send(
    arena: std.mem.Allocator,
    channel: *Channel,
    inputs: []const bale.bale_input,
    chunking: Chunking,
    meter: *Meter,
) !void {
    const source = try scan(channel.route, inputs, chunking, meter);
    defer bale.bale_source_destroy(source);

    const manifest = bale.bale_source_get_manifest(source);
    try messages.send(&channel.outgoing, .manifest, &.{manifest.data[0..manifest.size]});

    const reply: Message = try .receive(&channel.incoming);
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

// NOTE: stops once the inputs are listed, so nothing is hashed before the peer accepts.
pub fn list(
    inputs: []const bale.bale_input,
    names: []const []const u8,
) !sessions.BaleOffer {
    const options = std.mem.zeroes(bale.bale_transfer_options);

    var failure: bale.bale_error = undefined;
    var scanner: ?*bale.bale_scan = null;
    const started = bale.bale_scan_start(inputs.ptr, inputs.len, &options, &scanner, &failure);
    try disk.check(started, &failure);
    defer bale.bale_scan_destroy(scanner);

    var done = false;
    while (!done and !bale.bale_scan_get_progress(scanner).listed) {
        try disk.check(bale.bale_scan_step(scanner, &done, &failure), &failure);
    }
    const listed = bale.bale_scan_get_progress(scanner);

    return .{
        .names = names,
        .entries = listed.total_entries,
        .bytes = listed.total_bytes,
    };
}

fn scan(
    route: @FieldType(Channel, "route"),
    inputs: []const bale.bale_input,
    chunking: Chunking,
    meter: *Meter,
) !?*bale.bale_source {
    var options = std.mem.zeroes(bale.bale_transfer_options);
    options.chunking = @backingInt(chunking);
    switch (route) {
        .direct => {
            options.codec = bale.BALE_CODEC_LZ4;
            // NOTE: level zero selects bale's default, which is the far slower LZ4HC.
            options.level = 1;
        },
        .relay, .iroh, .iroh_relay => options.codec = bale.BALE_CODEC_ZSTD,
    }

    var failure: bale.bale_error = undefined;
    var scanner: ?*bale.bale_scan = null;
    const started = bale.bale_scan_start(inputs.ptr, inputs.len, &options, &scanner, &failure);
    try disk.check(started, &failure);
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

fn receiveManifest(arena: std.mem.Allocator, channel: *Channel) ![]const u8 {
    const message: Message = try .receive(&channel.incoming);
    if (message.kind != .manifest or message.length > max_manifest) {
        return error.InvalidMessage;
    }

    const buffer = try arena.alloc(u8, @intCast(message.length));
    return message.read(&channel.incoming, buffer);
}

// SECURITY: the user agreed to the offer, so the manifest may not name or hold more than it said.
fn verify(arena: std.mem.Allocator, manifest: []const u8, offered: sessions.BaleOffer) !void {
    var names: std.StringHashMapUnmanaged(void) = .empty;
    for (offered.names) |name| {
        try names.put(arena, name, {});
    }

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

    const totals = bale.bale_manifest_get_totals(opened);
    if (totals.entries > offered.entries or totals.bytes > offered.bytes) {
        return error.OfferMismatch;
    }

    for (0..bale.bale_manifest_entry_count(opened)) |i| {
        const path = std.mem.span(bale.bale_manifest_entry_at(opened, i).entry.path);
        const end = std.mem.indexOfScalar(u8, path, '/') orelse path.len;
        if (!names.contains(path[0..end])) {
            return error.OfferMismatch;
        }
    }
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
    offered: sessions.BaleOffer,
    target: Target,
    meter: *Meter,
) !Report {
    for (offered.names) |name| {
        _ = try disk.entryName(arena, name);
    }
    const manifest = try receiveManifest(arena, channel);
    try verify(arena, manifest, offered);

    try Io.Dir.cwd().createDirPath(io, target.directory);
    try Io.Dir.cwd().createDirPath(io, target.state_directory);
    const state_directory = try arena.dupeSentinel(u8, target.state_directory, 0);

    var failure: bale.bale_error = undefined;
    const pruned = bale.bale_state_prune(state_directory, stale_state_seconds, null, &failure);
    try disk.check(pruned, &failure);

    var receiver: ?*bale.bale_receiver = null;
    const opened = bale.bale_receiver_open(
        state_directory,
        manifest.ptr,
        manifest.len,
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
    try seed(io, arena, receiver, offered.names, target.directory);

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
    names: []const []const u8,
    directory: []const u8,
) !void {
    var existing: std.ArrayList([*c]const u8) = .empty;
    for (names) |name| {
        const path = try std.fs.path.joinZ(arena, &.{ directory, name });
        _ = Io.Dir.cwd().statFile(io, path, .{ .follow_symlinks = false }) catch continue;
        try existing.append(arena, path.ptr);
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

test "a manifest may not exceed what was offered" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "a.txt", .data = "saltus" });
    const path = try tmp.dir.realPathFileAlloc(std.testing.io, "a.txt", arena.allocator());

    const inputs: []const bale.bale_input = &.{.{
        .path = path.ptr,
        .name = "a.txt",
    }};
    const offered = try list(inputs, &.{"a.txt"});
    var meter: Meter = try .init(std.testing.io);
    const source = try scan(.direct, inputs, .fixed, &meter);
    defer bale.bale_source_destroy(source);
    const encoded = bale.bale_source_get_manifest(source);
    const manifest = encoded.data[0..encoded.size];

    try verify(arena.allocator(), manifest, offered);

    var renamed = offered;
    renamed.names = &.{"b.txt"};
    try std.testing.expectError(error.OfferMismatch, verify(arena.allocator(), manifest, renamed));

    var smaller = offered;
    smaller.bytes -= 1;
    try std.testing.expectError(error.OfferMismatch, verify(arena.allocator(), manifest, smaller));
}
