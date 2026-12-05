const std = @import("std");
const builtin = @import("builtin");

const codes = @import("wormhole/code.zig");
const words = @import("wormhole/words.zig");

const Io = std.Io;

const prompt = "code: ";

const key = struct {
    const interrupt = 3;
    const end_of_input = 4;
    const backspace = 8;
    const clear_line = 21;
    const escape = 27;
    const delete = 127;
};

pub fn read(io: Io, input: *Io.Reader, output: *Io.Writer, buffer: []u8) ![]const u8 {
    const stdin = Io.File.stdin();
    const interactive = try stdin.isTty(io) and try Io.File.stdout().isTty(io);
    if (!interactive) {
        try output.writeAll(prompt);
        try output.flush();

        const line = try input.takeDelimiter('\n') orelse return error.NoInput;
        const code = std.mem.trim(u8, line, " \t\r");
        if (code.len > buffer.len) {
            return error.InvalidCode;
        }
        @memcpy(buffer[0..code.len], code);
        return buffer[0..code.len];
    }

    const raw: RawMode = try .enter(stdin.handle);
    defer raw.leave();

    if (builtin.os.tag == .windows) {
        var key_buffer: [16]u8 = undefined;
        var keys: ConsoleKeys = .init(io, stdin.handle, &key_buffer);
        return edit(&keys.interface, output, buffer);
    }
    return edit(input, output, buffer);
}

fn edit(input: *Io.Reader, output: *Io.Writer, buffer: []u8) ![]const u8 {
    var line: Line = .{ .buffer = buffer, .output = output };
    try output.writeAll(prompt);

    while (true) {
        try output.flush();
        switch (try input.takeByte()) {
            '\r', '\n' => break,
            '\t' => try line.complete(),
            key.backspace, key.delete => try line.erase(),
            key.clear_line => while (line.length != 0) {
                try line.erase();
            },
            key.escape => try skipSequence(input),
            key.interrupt => {
                try newLine(output);
                return error.Interrupted;
            },
            key.end_of_input => if (line.length == 0) {
                try newLine(output);
                return error.NoInput;
            },
            '!'...'~' => |byte| try line.insert(&.{byte}),
            else => {},
        }
    }

    try newLine(output);
    return line.text();
}

fn newLine(output: *Io.Writer) !void {
    try output.writeAll("\r\n");
    try output.flush();
}

// NOTE: arrows and function keys arrive as sequences, which must not end up in the code.
fn skipSequence(input: *Io.Reader) !void {
    const introducer = try input.takeByte();
    if (introducer != '[' and introducer != 'O') {
        return;
    }

    while (true) {
        switch (try input.takeByte()) {
            '@'...'~' => return,
            else => {},
        }
    }
}

const Line = struct {
    buffer: []u8,
    output: *Io.Writer,
    length: usize = 0,

    fn text(line: *const Line) []const u8 {
        return line.buffer[0..line.length];
    }

    fn insert(line: *Line, bytes: []const u8) !void {
        if (bytes.len > line.buffer.len - line.length) {
            return;
        }

        @memcpy(line.buffer[line.length..][0..bytes.len], bytes);
        line.length += bytes.len;
        try line.output.writeAll(bytes);
    }

    fn erase(line: *Line) !void {
        if (line.length == 0) {
            return;
        }

        line.length -= 1;
        try line.output.writeAll("\x08 \x08");
    }

    // NOTE: the nameplate is not completed, as only the mailbox knows which ones are in use.
    fn complete(line: *Line) !void {
        const typed = line.text();
        const dash = std.mem.lastIndexOfScalar(u8, typed, '-') orelse return;
        const index = std.mem.countScalar(u8, typed, '-') - 1;
        const list = if (index % 2 == 0) &words.odd else &words.even;
        const partial = typed[dash + 1 ..];

        var common: []const u8 = "";
        var matches: usize = 0;
        for (list) |word| {
            if (!std.mem.startsWith(u8, word, partial)) {
                continue;
            }

            if (matches == 0) {
                common = word;
            } else {
                common = common[0 .. std.mem.findDiff(u8, common, word) orelse common.len];
            }
            matches += 1;
        }

        if (matches == 0) {
            return;
        }

        if (common.len > partial.len) {
            try line.insert(common[partial.len..]);
        } else if (matches > 1) {
            return line.show(list, partial);
        }

        if (matches == 1 and index + 1 < codes.default_word_count) {
            try line.insert("-");
        }
    }

    fn show(line: *Line, list: []const []const u8, partial: []const u8) !void {
        try line.output.writeAll("\r\n");
        for (list) |word| {
            if (std.mem.startsWith(u8, word, partial)) {
                try line.output.print("{s}  ", .{word});
            }
        }
        try line.output.print("\r\n{s}{s}", .{ prompt, line.text() });
    }
};

const RawMode = if (builtin.os.tag == .windows) WindowsRawMode else PosixRawMode;

const PosixRawMode = struct {
    handle: std.posix.fd_t,
    saved: std.posix.termios,

    // NOTE: signals are off so that ctrl-c reaches `edit`, which leaves the terminal restored.
    fn enter(handle: std.posix.fd_t) !PosixRawMode {
        const saved = try std.posix.tcgetattr(handle);
        var raw = saved;
        raw.lflag.ICANON = false;
        raw.lflag.ECHO = false;
        raw.lflag.ISIG = false;
        raw.cc[@backingInt(std.posix.V.MIN)] = 1;
        raw.cc[@backingInt(std.posix.V.TIME)] = 0;
        try std.posix.tcsetattr(handle, .NOW, raw);

        return .{ .handle = handle, .saved = saved };
    }

    fn leave(mode: PosixRawMode) void {
        std.posix.tcsetattr(mode.handle, .NOW, mode.saved) catch |err| {
            std.log.warn("could not restore the terminal: {t}", .{err});
        };
    }
};

const WindowsRawMode = struct {
    const Handle = std.os.windows.HANDLE;

    const processed_input = 0x0001;
    const line_input = 0x0002;
    const echo_input = 0x0004;
    const virtual_terminal_input = 0x0200;

    extern "kernel32" fn GetConsoleMode(handle: Handle, mode: *u32) callconv(.winapi) i32;
    extern "kernel32" fn SetConsoleMode(handle: Handle, mode: u32) callconv(.winapi) i32;

    handle: Handle,
    saved: u32,

    fn enter(handle: Handle) !WindowsRawMode {
        var saved: u32 = 0;
        if (GetConsoleMode(handle, &saved) == 0) {
            return error.NotATerminal;
        }

        const cleared: u32 = processed_input | line_input | echo_input;
        if (SetConsoleMode(handle, (saved & ~cleared) | virtual_terminal_input) == 0) {
            return error.NotATerminal;
        }

        return .{ .handle = handle, .saved = saved };
    }

    fn leave(mode: WindowsRawMode) void {
        if (SetConsoleMode(mode.handle, mode.saved) == 0) {
            std.log.warn("could not restore the console", .{});
        }
    }
};

// NOTE: a canceled `ReadFile` stays pending in the Windows console and swallows the next key, so
// this only reads events that are already there.
const ConsoleKeys = struct {
    const Handle = std.os.windows.HANDLE;

    const signaled = 0;
    const key_event = 1;
    const poll_milliseconds = 50;

    // NOTE: `INPUT_RECORD`, with its union taken as a `KEY_EVENT_RECORD`.
    const Record = extern struct {
        event_type: u16,
        key_down: i32,
        repeat_count: u16,
        virtual_key: u16,
        scan_code: u16,
        character: u16,
        control_keys: u32,
    };

    comptime {
        std.debug.assert(@sizeOf(Record) == 20);
    }

    extern "kernel32" fn WaitForSingleObject(handle: Handle, milliseconds: u32) callconv(.winapi) u32;
    extern "kernel32" fn ReadConsoleInputW(
        handle: Handle,
        records: *Record,
        length: u32,
        read_count: *u32,
    ) callconv(.winapi) i32;

    io: Io,
    handle: Handle,
    interface: Io.Reader,

    fn init(io: Io, handle: Handle, buffer: []u8) ConsoleKeys {
        return .{
            .io = io,
            .handle = handle,
            .interface = .{
                .vtable = &.{ .stream = stream },
                .buffer = buffer,
                .seek = 0,
                .end = 0,
            },
        };
    }

    fn stream(reader: *Io.Reader, writer: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const keys: *ConsoleKeys = @alignCast(@fieldParentPtr("interface", reader));
        if (limit == .nothing) {
            return 0;
        }

        while (true) {
            keys.io.checkCancel() catch return error.ReadFailed;
            if (WaitForSingleObject(keys.handle, poll_milliseconds) != signaled) {
                continue;
            }

            var record: Record = undefined;
            var count: u32 = 0;
            if (ReadConsoleInputW(keys.handle, &record, 1, &count) == 0 or count == 0) {
                return error.ReadFailed;
            }

            const typed = record.event_type == key_event and record.key_down != 0;
            if (typed and record.character != 0 and record.character < 0x80) {
                try writer.writeByte(@intCast(record.character));
                return 1;
            }
        }
    }
};

fn expectLine(expected: []const u8, typed: []const u8) !void {
    var input: Io.Reader = .fixed(typed);
    var echo: [1024]u8 = undefined;
    var output: Io.Writer = .fixed(&echo);
    var buffer: [64]u8 = undefined;
    try std.testing.expectEqualStrings(expected, try edit(&input, &output, &buffer));
}

test "tab completes each word from its own list" {
    try expectLine("7-adviser-aardvark", "7-adv\taar\t\r");
    try expectLine("7-ad", "7-ad\t\r");
    try expectLine("7", "7\t\r");
}

test "editing keys change the line and arrows are ignored" {
    try expectLine("8-x", "7\x7f8\x1b[D-x\r");
    try expectLine("9", "7-abc\x159\r");
}
