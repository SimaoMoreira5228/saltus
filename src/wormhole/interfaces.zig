const std = @import("std");
const builtin = @import("builtin");

pub const Address = union(enum) {
    ip4: [4]u8,
    ip6: [16]u8,
};

const max_per_family = 8;
pub const max_addresses = 2 * max_per_family;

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

const windows_inet = 2;
const windows_inet6 = 23;
const windows_preferred = 4;

// NOTE: `MIB_UNICASTIPADDRESS_ROW`, with the `SOCKADDR_INET` union flattened.
const WindowsRow = extern struct {
    family: u16,
    port: u16,
    address: [24]u8,
    interface_luid: u64,
    interface_index: u32,
    prefix_origin: u32,
    suffix_origin: u32,
    valid_lifetime: u32,
    preferred_lifetime: u32,
    prefix_length: u8,
    skip_as_source: u8,
    state: u32,
    scope: u32,
    created: i64,
};

const WindowsTable = extern struct {
    count: u32,
    rows: [1]WindowsRow,
};

comptime {
    std.debug.assert(@sizeOf(WindowsRow) == 80);
}

extern "iphlpapi" fn GetUnicastIpAddressTable(
    family: u16,
    table: *?*WindowsTable,
) callconv(.winapi) u32;
extern "iphlpapi" fn FreeMibTable(table: *anyopaque) callconv(.winapi) void;

const Collection = struct {
    out: []Address,
    count: usize = 0,
    ip4: usize = 0,
    ip6: usize = 0,

    fn add(collection: *Collection, address: Address) void {
        if (!reachable(address) or collection.count == collection.out.len) {
            return;
        }

        const family = switch (address) {
            .ip4 => &collection.ip4,
            .ip6 => &collection.ip6,
        };
        if (family.* == max_per_family) {
            return;
        }

        family.* += 1;
        collection.out[collection.count] = address;
        collection.count += 1;
    }
};

pub fn collect(out: []Address) []Address {
    var collection: Collection = .{ .out = out };
    if (builtin.os.tag == .windows) {
        collectWindows(&collection);
    } else {
        collectPosix(&collection);
    }
    return out[0..collection.count];
}

fn collectPosix(collection: *Collection) void {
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
        if (address.family == std.posix.AF.INET) {
            const ip4: *const std.posix.sockaddr.in = @ptrCast(@alignCast(address));
            collection.add(.{ .ip4 = @bitCast(ip4.addr) });
        } else if (address.family == std.posix.AF.INET6) {
            const ip6: *const std.posix.sockaddr.in6 = @ptrCast(@alignCast(address));
            collection.add(.{ .ip6 = ip6.addr });
        }
    }
}

fn collectWindows(collection: *Collection) void {
    var result: ?*WindowsTable = null;
    if (GetUnicastIpAddressTable(0, &result) != 0) {
        return;
    }
    const table = result orelse return;
    defer FreeMibTable(table);

    const rows: [*]const WindowsRow = &table.rows;
    for (rows[0..table.count]) |row| {
        if (row.state != windows_preferred) {
            continue;
        }

        if (row.family == windows_inet) {
            collection.add(.{ .ip4 = row.address[0..4].* });
        } else if (row.family == windows_inet6) {
            collection.add(.{ .ip6 = row.address[4..20].* });
        }
    }
}

// NOTE: link-local IPv6 needs a zone that only means something on the machine that named it.
fn reachable(address: Address) bool {
    switch (address) {
        .ip4 => |bytes| {
            const link_local = bytes[0] == 169 and bytes[1] == 254;
            return bytes[0] != 0 and bytes[0] != 127 and !link_local;
        },
        .ip6 => |bytes| {
            const link_local = bytes[0] == 0xfe and bytes[1] & 0xc0 == 0x80;
            const multicast = bytes[0] == 0xff;
            const reserved = std.mem.allEqual(u8, bytes[0..8], 0);
            return !link_local and !multicast and !reserved;
        },
    }
}

test "only addresses another machine can dial are offered" {
    var global: [16]u8 = @splat(0);
    global[0] = 0x20;
    global[15] = 1;
    var unique_local = global;
    unique_local[0] = 0xfd;
    var link_local = global;
    link_local[0] = 0xfe;
    link_local[1] = 0x80;
    var loopback: [16]u8 = @splat(0);
    loopback[15] = 1;

    try std.testing.expect(reachable(.{ .ip6 = global }));
    try std.testing.expect(reachable(.{ .ip6 = unique_local }));
    try std.testing.expect(!reachable(.{ .ip6 = link_local }));
    try std.testing.expect(!reachable(.{ .ip6 = loopback }));
    try std.testing.expect(reachable(.{ .ip4 = .{ 192, 168, 1, 2 } }));
    try std.testing.expect(!reachable(.{ .ip4 = .{ 127, 0, 0, 1 } }));
    try std.testing.expect(!reachable(.{ .ip4 = .{ 169, 254, 3, 4 } }));
}
