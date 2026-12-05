const std = @import("std");

const Io = std.Io;
const Ed25519 = std.crypto.sign.Ed25519;

const file_name = "identity";

pub const Id = [2 * Ed25519.PublicKey.encoded_length]u8;

pub const Identity = struct {
    seed: [Ed25519.KeyPair.seed_length]u8,
    id: Id,

    // SECURITY: the key is who this install is to its contacts, so only its owner may read it.
    pub fn load(io: Io, arena: std.mem.Allocator, directory: []const u8) !Identity {
        try Io.Dir.cwd().createDirPath(io, directory);
        const path = try std.fs.path.join(arena, &.{ directory, file_name });

        var identity: Identity = undefined;
        if (Io.Dir.cwd().readFile(io, path, &identity.seed)) |stored| {
            if (stored.len != identity.seed.len) {
                return error.InvalidIdentity;
            }
        } else |err| {
            if (err != error.FileNotFound) {
                return err;
            }

            io.random(&identity.seed);
            const permissions: Io.File.Permissions = if (Io.File.Permissions.has_executable_bit)
                .fromMode(0o600)
            else
                .default_file;
            try Io.Dir.cwd().writeFile(io, .{
                .sub_path = path,
                .data = &identity.seed,
                .flags = .{ .exclusive = true, .permissions = permissions },
            });
        }

        const pair = try Ed25519.KeyPair.generateDeterministic(identity.seed);
        identity.id = std.fmt.bytesToHex(pair.public_key.toBytes(), .lower);
        return identity;
    }
};
