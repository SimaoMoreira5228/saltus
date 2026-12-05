const std = @import("std");

const transit = @import("../wormhole/transit.zig");

const Io = std.Io;

const redraw_interval: Io.Duration = .fromMilliseconds(100);

pub const Meter = struct {
    pub const unknown = std.math.maxInt(u64);

    io: Io,
    enabled: bool,
    active: bool,
    label: []const u8,
    route: ?transit.Route,
    total: u64,
    done: u64,
    started: Io.Timestamp,
    drawn: Io.Timestamp,
    width: usize,

    pub fn init(io: Io) !Meter {
        return .{
            .io = io,
            .enabled = try Io.File.stderr().isTty(io),
            .active = false,
            .label = "",
            .route = null,
            .total = 0,
            .done = 0,
            .started = .zero,
            .drawn = .zero,
            .width = 0,
        };
    }

    pub fn begin(meter: *Meter, label: []const u8, total: u64, route: ?transit.Route) void {
        meter.active = true;
        meter.label = label;
        meter.route = route;
        meter.total = total;
        meter.done = 0;
        meter.started = Io.Clock.awake.now(meter.io);
        meter.drawn = meter.started;
        meter.width = 0;
    }

    pub fn update(meter: *Meter, done: u64) void {
        meter.done = done;
        if (!meter.enabled) {
            return;
        }

        const now = Io.Clock.awake.now(meter.io);
        if (meter.drawn.durationTo(now).nanoseconds < redraw_interval.nanoseconds) {
            return;
        }
        meter.drawn = now;
        meter.draw(now, "");
    }

    pub fn end(meter: *Meter) void {
        if (meter.enabled and meter.active) {
            meter.draw(Io.Clock.awake.now(meter.io), "\n");
        }
        meter.active = false;
    }

    // NOTE: progress is cosmetic, so a terminal that stops taking it does not fail the transfer.
    fn draw(meter: *Meter, now: Io.Timestamp, terminator: []const u8) void {
        var line_buffer: [160]u8 = undefined;
        var line: Io.Writer = .fixed(&line_buffer);
        const elapsed: u64 = @intCast(meter.started.durationTo(now).nanoseconds);
        meter.describe(&line, elapsed) catch {};

        var buffer: [256]u8 = undefined;
        var stderr = Io.File.stderr().writerStreaming(meter.io, &buffer);
        const text = line.buffered();
        stderr.interface.print("\r{s}", .{text}) catch return;
        stderr.interface.splatByteAll(' ', meter.width -| text.len) catch return;
        stderr.interface.writeAll(terminator) catch return;
        stderr.interface.flush() catch return;
        meter.width = text.len;
    }

    fn describe(meter: *const Meter, writer: *Io.Writer, elapsed_nanoseconds: u64) !void {
        if (meter.total == unknown) {
            const rate = @as(u128, meter.done) * std.time.ns_per_s / @max(elapsed_nanoseconds, 1);
            try writer.print("{s} {Bi:.1}  {Bi:.1}/s", .{
                meter.label,
                meter.done,
                @as(u64, @intCast(rate)),
            });
            return meter.describeRoute(writer);
        }

        const done = @min(meter.done, meter.total);
        const percent = if (meter.total == 0) 100 else @as(u128, done) * 100 / meter.total;
        const rate = @as(u128, done) * std.time.ns_per_s / @max(elapsed_nanoseconds, 1);

        try writer.print("{s} {d}%  {Bi:.1} of {Bi:.1}  {Bi:.1}/s", .{
            meter.label,
            percent,
            done,
            meter.total,
            @as(u64, @intCast(rate)),
        });
        if (rate != 0 and done < meter.total) {
            const seconds: u64 = @intCast((meter.total - done) / rate);
            try writer.print("  ETA {d}:{d:0>2}", .{ seconds / 60, seconds % 60 });
        }
        try meter.describeRoute(writer);
    }

    fn describeRoute(meter: *const Meter, writer: *Io.Writer) !void {
        if (meter.route) |route| {
            try writer.print("  {s}", .{route.label()});
        }
    }
};

test "progress line carries rate, time left and route" {
    var meter: Meter = try .init(std.testing.io);
    meter.begin("sending", 300 * 1024 * 1024, .relay);
    meter.done = 100 * 1024 * 1024;

    var buffer: [160]u8 = undefined;
    var writer: Io.Writer = .fixed(&buffer);
    try meter.describe(&writer, std.time.ns_per_s);
    try std.testing.expectEqualStrings(
        "sending 33%  100.0MiB of 300.0MiB  100.0MiB/s  ETA 0:02  relay",
        writer.buffered(),
    );

    meter.total = Meter.unknown;
    writer.end = 0;
    try meter.describe(&writer, std.time.ns_per_s);
    try std.testing.expectEqualStrings("sending 100.0MiB  100.0MiB/s  relay", writer.buffered());
}
