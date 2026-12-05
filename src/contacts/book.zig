const std = @import("std");

const identities = @import("identity.zig");

const Io = std.Io;
const Id = identities.Id;

const file_name = "contacts.json";
const max_size = 1024 * 1024;

pub const Contact = struct {
    name: []const u8,
    id: []const u8,
    // SECURITY: null means every offer is asked about.
    accept_up_to: ?u64 = null,
};

pub const Book = struct {
    io: Io,
    arena: std.mem.Allocator,
    path: []const u8,
    contacts: std.ArrayList(Contact),

    pub fn load(io: Io, arena: std.mem.Allocator, directory: []const u8) !Book {
        var book: Book = .{
            .io = io,
            .arena = arena,
            .path = try std.fs.path.join(arena, &.{ directory, file_name }),
            .contacts = .empty,
        };

        const limit: Io.Limit = .limited(max_size);
        const json = Io.Dir.cwd().readFileAlloc(io, book.path, arena, limit) catch |err| {
            return if (err == error.FileNotFound) book else err;
        };
        const stored = try std.json.parseFromSliceLeaky([]const Contact, arena, json, .{
            .allocate = .alloc_always,
        });
        try book.contacts.appendSlice(arena, stored);
        return book;
    }

    pub fn named(book: *const Book, name: []const u8) ?usize {
        for (book.contacts.items, 0..) |contact, i| {
            if (std.ascii.eqlIgnoreCase(contact.name, name)) {
                return i;
            }
        }
        return null;
    }

    pub fn identified(book: *const Book, id: []const u8) ?usize {
        for (book.contacts.items, 0..) |contact, i| {
            if (std.mem.eql(u8, contact.id, id)) {
                return i;
            }
        }
        return null;
    }

    // NOTE: pairing again with a known key replaces it; a taken name gets a number.
    pub fn add(book: *Book, name: []const u8, id: []const u8) ![]const u8 {
        if (book.identified(id)) |known| {
            _ = book.contacts.orderedRemove(known);
        }

        var chosen = name;
        var number: usize = 2;
        while (book.named(chosen) != null) : (number += 1) {
            chosen = try std.fmt.allocPrint(book.arena, "{s}-{d}", .{ name, number });
        }

        try book.contacts.append(book.arena, .{ .name = chosen, .id = id });
        try book.save();
        return chosen;
    }

    pub fn remove(book: *Book, name: []const u8) !void {
        const index = book.named(name) orelse return error.UnknownContact;
        _ = book.contacts.orderedRemove(index);
        try book.save();
    }

    pub fn rename(book: *Book, name: []const u8, new_name: []const u8) !void {
        const index = book.named(name) orelse return error.UnknownContact;
        if (new_name.len == 0 or (book.named(new_name) orelse index) != index) {
            return error.NameTaken;
        }
        book.contacts.items[index].name = new_name;
        try book.save();
    }

    pub fn permit(book: *Book, name: []const u8, accept_up_to: ?u64) !void {
        const index = book.named(name) orelse return error.UnknownContact;
        book.contacts.items[index].accept_up_to = accept_up_to;
        try book.save();
    }

    fn save(book: *const Book) !void {
        const json = try std.json.Stringify.valueAlloc(book.arena, book.contacts.items, .{
            .whitespace = .indent_2,
        });

        var file = try Io.Dir.cwd().createFileAtomic(book.io, book.path, .{ .replace = true });
        defer file.deinit(book.io);
        try file.file.writeStreamingAll(book.io, json);
        try file.replace(book.io);
    }
};

test "pairing again replaces a key and its permissions, and a taken name is numbered" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const directory = try tmp.dir.realPathFileAlloc(std.testing.io, ".", arena.allocator());

    var book: Book = try .load(std.testing.io, arena.allocator(), directory);
    try std.testing.expectEqualStrings("laptop", try book.add("laptop", "aa"));
    try std.testing.expectEqualStrings("laptop-2", try book.add("laptop", "bb"));
    try book.permit("laptop", std.math.maxInt(u64));
    try book.permit("laptop-2", 5);
    try std.testing.expectEqualStrings("desk", try book.add("desk", "aa"));
    try std.testing.expectError(error.NameTaken, book.rename("desk", "Laptop-2"));
    try book.rename("desk", "Desk");

    const reloaded: Book = try .load(std.testing.io, arena.allocator(), directory);
    try std.testing.expectEqual(2, reloaded.contacts.items.len);
    try std.testing.expectEqual(null, reloaded.contacts.items[reloaded.identified("aa").?].accept_up_to);
    try std.testing.expectEqual(5, reloaded.contacts.items[reloaded.identified("bb").?].accept_up_to);
    try std.testing.expectEqualStrings("bb", reloaded.contacts.items[reloaded.named("laptop-2").?].id);
    try std.testing.expectEqualStrings("Desk", reloaded.contacts.items[reloaded.identified("aa").?].name);
}
