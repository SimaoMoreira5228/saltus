const std = @import("std");

const words = @import("../wormhole/words.zig");

const Argon2 = std.crypto.pwhash.argon2;
const Ed25519 = std.crypto.sign.Ed25519;
const Cipher = std.crypto.aead.chacha_poly.XChaCha20Poly1305;

pub const word_count = 5;

// SECURITY: five words are about 40 bits, so every guess an attacker makes offline has to cost
// time and memory. The record's key is public on the DHT and can be ground against the code.
const cost: Argon2.Params = .{ .t = 3, .m = 64 * 1024, .p = 1 };
const salt = "saltus dht code v1";

pub const Secret = struct {
    key_pair: Ed25519.KeyPair,
    sealing_key: [Cipher.key_length]u8,

    pub fn derive(io: std.Io, code: []const u8) !Secret {
        var material: [Ed25519.KeyPair.seed_length + Cipher.key_length]u8 = undefined;
        try Argon2.kdf(std.heap.page_allocator, &material, code, salt, cost, .argon2id, io);

        const seed = material[0..Ed25519.KeyPair.seed_length];
        return .{
            .key_pair = try .generateDeterministic(seed.*),
            .sealing_key = material[Ed25519.KeyPair.seed_length..].*,
        };
    }

    pub fn seal(secret: Secret, io: std.Io, arena: std.mem.Allocator, plain: []const u8) ![]u8 {
        const sealed = try arena.alloc(u8, Cipher.nonce_length + plain.len + Cipher.tag_length);
        const nonce = sealed[0..Cipher.nonce_length];
        const text = sealed[Cipher.nonce_length..][0..plain.len];
        const tag = sealed[Cipher.nonce_length + plain.len ..][0..Cipher.tag_length];

        io.random(nonce);
        Cipher.encrypt(text, tag, plain, "", nonce.*, secret.sealing_key);
        return sealed;
    }

    pub fn open(secret: Secret, arena: std.mem.Allocator, sealed: []const u8) ![]u8 {
        if (sealed.len < Cipher.nonce_length + Cipher.tag_length) {
            return error.InvalidRecord;
        }

        const nonce = sealed[0..Cipher.nonce_length];
        const text = sealed[Cipher.nonce_length .. sealed.len - Cipher.tag_length];
        const tag = sealed[sealed.len - Cipher.tag_length ..][0..Cipher.tag_length];

        const plain = try arena.alloc(u8, text.len);
        Cipher.decrypt(plain, text, tag.*, "", nonce.*, secret.sealing_key) catch {
            return error.InvalidRecord;
        };

        return plain;
    }
};

pub fn generate(io: std.Io, arena: std.mem.Allocator) ![]const u8 {
    var code: std.ArrayList(u8) = .empty;
    for (0..word_count) |i| {
        var byte: [1]u8 = undefined;
        io.random(&byte);

        if (i != 0) {
            try code.append(arena, '-');
        }
        try code.appendSlice(arena, list(i)[byte[0]]);
    }

    return code.items;
}

// NOTE: a wormhole code starts with a number and a ticket with its prefix, so words alone tell.
pub fn isCode(text: []const u8) bool {
    var parts = std.mem.splitScalar(u8, text, '-');
    var count: usize = 0;
    while (parts.next()) |part| : (count += 1) {
        if (count >= word_count or !listed(list(count), part)) {
            return false;
        }
    }

    return count == word_count;
}

fn list(position: usize) *const [256][]const u8 {
    return if (position % 2 == 0) &words.odd else &words.even;
}

fn listed(candidates: *const [256][]const u8, word: []const u8) bool {
    for (candidates) |candidate| {
        if (std.ascii.eqlIgnoreCase(candidate, word)) {
            return true;
        }
    }

    return false;
}

test "a code made here is recognised and others are not" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    const code = try generate(std.testing.io, arena.allocator());

    try std.testing.expect(isCode(code));
    try std.testing.expect(!isCode("7-guitarist-revenge"));
    try std.testing.expect(!isCode("saltus1abc"));
    try std.testing.expect(!isCode(code[0 .. code.len - 1]));
}

test "a record opens only with the code it was sealed under" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const mine: Secret = try .derive(std.testing.io, "guitarist-absurd-aftermath-acme-alkali");
    const same: Secret = try .derive(std.testing.io, "guitarist-absurd-aftermath-acme-alkali");
    const other: Secret = try .derive(std.testing.io, "guitarist-absurd-aftermath-acme-amulet");

    const sealed = try mine.seal(std.testing.io, allocator, "ticket");

    try std.testing.expectEqualStrings("ticket", try same.open(allocator, sealed));
    try std.testing.expectEqual(mine.key_pair.public_key.bytes, same.key_pair.public_key.bytes);
    try std.testing.expectError(error.InvalidRecord, other.open(allocator, sealed));
}
