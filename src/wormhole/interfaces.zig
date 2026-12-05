const std = @import("std");
const builtin = @import("builtin");

pub const Ip4 = [4]u8;

const loopback_flag = 0x8;
const up_and_running = 0x1 | 0x40;

// NOTE: only the leading members of `struct ifaddrs`, which Linux, macOS and the BSDs share.
const InterfaceAddress = extern struct {
    next: ?*InterfaceAddress,
    name: [*:0]const u8,
    flags: c_uint,
    address: ?*const std.posix.sockaddr,
};

extern "c" fn getifaddrs(list: *?*InterfaceAddress) c_int;
extern "c" fn freeifaddrs(list: ?*InterfaceAddress) void;

const WindowsRow = extern struct {
    address: Ip4,
    index: u32,
    mask: u32,
    broadcast: u32,
    reassembly_size: u32,
    unused: u16,
    type: u16,
};

const windows_unusable = 0x0008 | 0x0040;

extern "iphlpapi" fn GetIpAddrTable(table: *anyopaque, size: *u32, sorted: i32) callconv(.winapi) u32;

pub fn collect(out: []Ip4) []Ip4 {
    var count: usize = 0;
    if (builtin.os.tag == .windows) {
        collectWindows(out, &count);
    } else {
        collectPosix(out, &count);
    }
    return out[0..count];
}

fn collectPosix(out: []Ip4, count: *usize) void {
    var list: ?*InterfaceAddress = null;
    if (getifaddrs(&list) != 0) {
        return;
    }
    defer freeifaddrs(list);

    var next = list;
    while (next) |interface| : (next = interface.next) {
        const up = interface.flags & up_and_running == up_and_running;
        if (!up or interface.flags & loopback_flag != 0) {
            continue;
        }

        const address = interface.address orelse continue;
        if (address.family != std.posix.AF.INET) {
            continue;
        }

        const ip4: *const std.posix.sockaddr.in = @ptrCast(@alignCast(address));
        add(out, count, @bitCast(ip4.addr));
    }
}

fn collectWindows(out: []Ip4, count: *usize) void {
    var table: extern struct {
        count: u32,
        rows: [64]WindowsRow,
    } = undefined;
    var size: u32 = @sizeOf(@TypeOf(table));
    if (GetIpAddrTable(&table, &size, 0) != 0) {
        return;
    }

    for (table.rows[0..@min(table.count, table.rows.len)]) |row| {
        if (row.type & windows_unusable == 0) {
            add(out, count, row.address);
        }
    }
}

fn add(out: []Ip4, count: *usize, address: Ip4) void {
    const unspecified = address[0] == 0;
    const loopback = address[0] == 127;
    const link_local = address[0] == 169 and address[1] == 254;
    if (unspecified or loopback or link_local or count.* == out.len) {
        return;
    }

    out[count.*] = address;
    count.* += 1;
}
