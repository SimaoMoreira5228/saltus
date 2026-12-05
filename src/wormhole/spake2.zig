const std = @import("std");

const Edwards25519 = std.crypto.ecc.Edwards25519;
const scalar = Edwards25519.scalar;
const Sha256 = std.crypto.hash.sha2.Sha256;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;

const side_symmetric = 'S';

// NOTE: python-spake2's S element, `arbitrary_element(b"symmetric")`.
const blinding_bytes = [32]u8{
    0x6f, 0x00, 0xda, 0xe8, 0x7c, 0x1b, 0xe1, 0xa7, 0x3b, 0x59, 0x22, 0xef, 0x43, 0x1c, 0xd8, 0xf5,
    0x78, 0x79, 0x56, 0x9c, 0x22, 0x2d, 0x22, 0xb1, 0xcd, 0x71, 0xe8, 0x54, 0x6a, 0xb8, 0xe6, 0xf1,
};

pub const message_length = 33;
pub const key_length = 32;

pub const Spake2 = struct {
    secret: scalar.CompressedScalar,
    password_scalar: scalar.CompressedScalar,
    password_hash: [32]u8,
    identity_hash: [32]u8,
    message: [message_length]u8,

    pub const Error = error{InvalidPakeMessage};

    pub fn start(io: std.Io, password: []const u8, identity: []const u8) Spake2 {
        return startWithScalar(scalar.random(io), password, identity);
    }

    fn startWithScalar(
        secret: scalar.CompressedScalar,
        password: []const u8,
        identity: []const u8,
    ) Spake2 {
        var spake: Spake2 = .{
            .secret = secret,
            .password_scalar = passwordScalar(password),
            .password_hash = undefined,
            .identity_hash = undefined,
            .message = undefined,
        };
        Sha256.hash(password, &spake.password_hash, .{});
        Sha256.hash(identity, &spake.identity_hash, .{});

        // NOTE: neither multiplication can hit the identity, as the points have prime order and a
        // zero scalar has negligible probability.
        const public = Edwards25519.basePoint.mul(secret) catch unreachable;
        const blinded = blinding().mul(spake.password_scalar) catch unreachable;

        spake.message[0] = side_symmetric;
        spake.message[1..].* = public.add(blinded).toBytes();
        return spake;
    }

    pub fn finish(spake: *const Spake2, inbound: []const u8) Error![key_length]u8 {
        if (inbound.len != message_length or inbound[0] != side_symmetric) {
            return error.InvalidPakeMessage;
        }

        const theirs = inbound[1..message_length].*;
        const ours = spake.message[1..].*;
        if (std.mem.eql(u8, &theirs, &ours)) {
            return error.InvalidPakeMessage;
        }

        const element = Edwards25519.fromBytes(theirs) catch return error.InvalidPakeMessage;
        element.rejectIdentity() catch return error.InvalidPakeMessage;
        element.rejectUnexpectedSubgroup() catch return error.InvalidPakeMessage;

        const unblinding = blinding().mul(scalar.neg(spake.password_scalar)) catch unreachable;
        const shared = element.add(unblinding).mul(spake.secret) catch return error.InvalidPakeMessage;

        const ours_first = std.mem.lessThan(u8, &ours, &theirs);
        var transcript = Sha256.init(.{});
        transcript.update(&spake.password_hash);
        transcript.update(&spake.identity_hash);
        transcript.update(if (ours_first) &ours else &theirs);
        transcript.update(if (ours_first) &theirs else &ours);
        transcript.update(&shared.toBytes());
        return transcript.finalResult();
    }
};

fn blinding() Edwards25519 {
    return Edwards25519.fromBytes(blinding_bytes) catch unreachable;
}

fn passwordScalar(password: []const u8) scalar.CompressedScalar {
    const prk = HkdfSha256.extract("", password);
    var expanded: [48]u8 = undefined;
    HkdfSha256.expand(&expanded, "SPAKE2 pw", prk);

    var wide: [64]u8 = @splat(0);
    @memcpy(wide[0..expanded.len], &expanded);
    std.mem.reverse(u8, wide[0..expanded.len]);
    return scalar.reduce64(wide);
}

const testing = std.testing;

// NOTE: recorded from python-spake2 0.9. Our message in one and the shared element in the other
// encode with a trailing zero byte, which implementations that trim integers get wrong.
const python_vectors = [_]struct {
    password: []const u8,
    secret: u256,
    ours: []const u8,
    theirs: []const u8,
    key: []const u8,
}{
    .{
        .password = "208-guitarist-revenge",
        .secret = 6485487357952699380016374735734548472177072072108719038839059370176415877568,
        .ours = "535ee9833f7279eef47b7e995294fa79602ceed04e2492101746c162b98e703324",
        .theirs = "538c54f616367e705af5bb6f2f8ddf9890b4519c8fcb462c13bd45acf51e79c7f5",
        .key = "ad2d9dc1ae62eabdc784a84f75abd1fcd598661763690f7cfa20bdb2651c04ef",
    },
    .{
        .password = "315-guitarist-revenge",
        .secret = 927706291011165667635425598714659712457778887641391835826577945044718856476,
        .ours = "53c2b9a067e3f394e92b8712a1ac9d4ccdea39ec0451b8b7aea4a8ca442fc98900",
        .theirs = "5318c176811ba455aee0bbf26549723750b50df3e851f3f78010a1a449bf286feb",
        .key = "61e5392e02947f8247bacbf26a57af364b852f3e8c2669a7dce7e6674d684bdd",
    },
};

test "matches python-spake2" {
    for (python_vectors) |vector| {
        var secret: [32]u8 = undefined;
        std.mem.writeInt(u256, &secret, vector.secret, .little);

        const spake = Spake2.startWithScalar(
            secret,
            vector.password,
            "lothar.com/wormhole/text-or-file-xfer",
        );
        var expected: [message_length]u8 = undefined;
        _ = try std.fmt.hexToBytes(&expected, vector.ours);
        try testing.expectEqualSlices(u8, &expected, &spake.message);

        var theirs: [message_length]u8 = undefined;
        _ = try std.fmt.hexToBytes(&theirs, vector.theirs);
        var key: [key_length]u8 = undefined;
        _ = try std.fmt.hexToBytes(&key, vector.key);
        try testing.expectEqualSlices(u8, &key, &try spake.finish(&theirs));
    }
}

test "rejects reflected and low order messages" {
    const spake = Spake2.start(testing.io, "1-a-b", "app");
    try testing.expectError(error.InvalidPakeMessage, spake.finish(&spake.message));

    var identity: [message_length]u8 = @splat(0);
    identity[0] = side_symmetric;
    identity[1] = 1;
    try testing.expectError(error.InvalidPakeMessage, spake.finish(&identity));
}
