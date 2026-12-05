const std = @import("std");

const sodium = @import("sodium");

const Sha256 = std.crypto.hash.sha2.Sha256;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;

pub const Key = [32]u8;

pub const nonce_length = sodium.crypto_secretbox_NONCEBYTES;
pub const tag_length = sodium.crypto_secretbox_MACBYTES;
pub const Nonce = [nonce_length]u8;

// NOTE: libsodium only picks its SIMD back ends once this has run.
pub fn initialize() error{CryptoUnavailable}!void {
    if (sodium.sodium_init() < 0) {
        return error.CryptoUnavailable;
    }
}

pub fn derive(source: Key, purpose: []const u8) Key {
    const prk = HkdfSha256.extract("", &source);
    var key: Key = undefined;
    HkdfSha256.expand(&key, purpose, prk);
    return key;
}

pub fn phaseKey(shared: Key, side: []const u8, phase: []const u8) Key {
    const prefix = "wormhole:phase:";
    var purpose: [prefix.len + 2 * Sha256.digest_length]u8 = undefined;
    purpose[0..prefix.len].* = prefix.*;
    Sha256.hash(side, purpose[prefix.len..][0..Sha256.digest_length], .{});
    Sha256.hash(phase, purpose[prefix.len + Sha256.digest_length ..], .{});
    return derive(shared, &purpose);
}

// NOTE: `plain` may alias the ciphertext part of `out`.
pub fn seal(out: []u8, plain: []const u8, nonce: Nonce, key: Key) void {
    std.debug.assert(out.len == sealedLength(plain.len));
    const box = out[nonce_length..];
    const status = sodium.crypto_secretbox_detached(
        box[tag_length..].ptr,
        box[0..tag_length].ptr,
        plain.ptr,
        plain.len,
        &nonce,
        &key,
    );
    std.debug.assert(status == 0);
    out[0..nonce_length].* = nonce;
}

pub fn open(sealed: []u8, key: Key) error{DecryptionFailed}![]u8 {
    if (sealed.len < nonce_length + tag_length) {
        return error.DecryptionFailed;
    }

    const nonce = sealed[0..nonce_length].*;
    const box = sealed[nonce_length..];
    const plain = box[tag_length..];
    const status = sodium.crypto_secretbox_open_detached(
        plain.ptr,
        plain.ptr,
        box[0..tag_length].ptr,
        plain.len,
        &nonce,
        &key,
    );
    if (status != 0) {
        return error.DecryptionFailed;
    }

    return plain;
}

pub fn sealedLength(plain_length: usize) usize {
    return nonce_length + tag_length + plain_length;
}

test "derivations match magic-wormhole" {
    var shared: Key = undefined;
    for (&shared, 0..) |*byte, i| {
        byte.* = @intCast(i);
    }
    var expected: Key = undefined;

    _ = try std.fmt.hexToBytes(
        &expected,
        "4722d728ee796f79ec24614f9bf9cfe51131d957cafb0b5f4965c795ee4c09c0",
    );
    try std.testing.expectEqual(expected, phaseKey(shared, "side1", "version"));

    _ = try std.fmt.hexToBytes(
        &expected,
        "9329a646acaba7172c557c7971191ec6a1e287f84abe58c60dce2659c44c2925",
    );
    try std.testing.expectEqual(
        expected,
        derive(shared, "lothar.com/wormhole/text-or-file-xfer/transit-key"),
    );
}
