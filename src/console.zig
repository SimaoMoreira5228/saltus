const std = @import("std");

const Io = std.Io;

pub const Console = struct {
    io: Io,
    input: *Io.Reader,
    output: *Io.Writer,

    pub fn say(console: Console, comptime format: []const u8, args: anytype) !void {
        try console.output.print(format ++ "\n", args);
        try console.output.flush();
    }

    pub fn ask(console: Console, question: []const u8) ![]const u8 {
        try console.output.writeAll(question);
        try console.output.flush();

        const line = try console.input.takeDelimiter('\n') orelse return error.NoInput;
        return std.mem.trim(u8, line, " \t\r");
    }

    pub fn interactive(console: Console) !bool {
        return try Io.File.stdin().isTty(console.io) and try Io.File.stdout().isTty(console.io);
    }

    pub fn confirmed(console: Console, yes: bool) !bool {
        if (yes) {
            return true;
        }

        return std.ascii.eqlIgnoreCase(try console.ask("accept? [y/N] "), "y");
    }
};
