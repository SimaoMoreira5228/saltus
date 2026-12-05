const std = @import("std");
const builtin = @import("builtin");

const qrcodegen = @import("qrcodegen");

const Io = std.Io;

const quiet_zone = 2;
const buffer_length = 3918;
const utf8_code_page = 65001;

extern "kernel32" fn SetConsoleOutputCP(code_page: u32) callconv(.winapi) i32;

// NOTE: draws nothing unless stdout is a terminal that takes colour, which polarity depends on.
pub fn print(io: Io, writer: *Io.Writer, text: [:0]const u8) !void {
    const stdout = Io.File.stdout();
    if (!try stdout.isTty(io)) {
        return;
    }
    stdout.enableAnsiEscapeCodes(io) catch return;
    if (builtin.os.tag == .windows) {
        _ = SetConsoleOutputCP(utf8_code_page);
    }

    try render(writer, text);
    try writer.flush();
}

fn render(writer: *Io.Writer, text: [:0]const u8) !void {
    var scratch: [buffer_length]u8 = undefined;
    var code: [buffer_length]u8 = undefined;
    const encoded = qrcodegen.qrcodegen_encodeText(
        text.ptr,
        &scratch,
        &code,
        qrcodegen.qrcodegen_Ecc_LOW,
        1,
        40,
        qrcodegen.qrcodegen_Mask_AUTO,
        true,
    );
    if (!encoded) {
        return error.TextTooLongForQrCode;
    }

    const size = qrcodegen.qrcodegen_getSize(&code);
    var y: c_int = -quiet_zone;
    while (y < size + quiet_zone) : (y += 2) {
        try writer.writeAll("\x1b[30;107m");
        var x: c_int = -quiet_zone;
        while (x < size + quiet_zone) : (x += 1) {
            const top = qrcodegen.qrcodegen_getModule(&code, x, y);
            const bottom = qrcodegen.qrcodegen_getModule(&code, x, y + 1);
            try writer.writeAll(if (top and bottom)
                "█"
            else if (top)
                "▀"
            else if (bottom)
                "▄"
            else
                " ");
        }
        try writer.writeAll("\x1b[0m\n");
    }
}
