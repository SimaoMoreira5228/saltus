const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const triple = rustTriple(b, target.result) orelse {
        std.log.err("iroh does not build for this target; pass -Diroh=false", .{});
        b.invalid_user_input = true;
        return;
    };
    // NOTE: Rust on Windows is usually the MSVC one, which cannot build the GNU target alone.
    const host = b.graph.host.result;
    const native = host.os.tag != .windows and
        std.mem.eql(u8, triple, rustTriple(b, host) orelse "");

    // NOTE: zig ships no Apple frameworks, so another system has to be given an SDK.
    const needs_sdk = target.result.os.tag == .macos and b.graph.host.result.os.tag != .macos;
    const sdk = b.graph.environ_map.get("SDKROOT");
    if (needs_sdk and sdk == null) {
        std.log.err("iroh for macOS needs SDKROOT set to an SDK; or pass -Diroh=false", .{});
        b.invalid_user_input = true;
        return;
    }

    // NOTE: cargo-zigbuild is only needed to cross-compile.
    const cargo = b.addSystemCommand(&.{ "cargo", if (native) "build" else "zigbuild" });
    // NOTE: zig reports a step that writes to stderr as a failed command, and cargo's progress does.
    cargo.addArgs(&.{ "--quiet", "--release", "--locked", "--lib", "--target", triple, "--manifest-path" });
    cargo.addFileArg(b.path("Cargo.toml"));
    cargo.addArg("--target-dir");
    const output = cargo.addOutputDirectoryArg("target");
    cargo.addFileInput(b.path("Cargo.lock"));
    cargo.addFileInput(b.path("src/lib.rs"));
    if (!native) {
        cargo.setEnvironmentVariable("CARGO_ZIGBUILD_ZIG_PATH", b.graph.zig_exe);
    }

    if (target.result.os.tag == .windows and target.result.cpu.arch == .aarch64) {
        cargo.setEnvironmentVariable(
            "CARGO_TARGET_AARCH64_PC_WINDOWS_GNULLVM_RUSTFLAGS",
            "-Clink-arg=-lunwind",
        );
    }

    const declarations = b.addTranslateC(.{
        .root_source_file = b.path("saltus_iroh.h"),
        .target = target,
        .optimize = optimize,
    });
    const module = declarations.addModule("iroh");
    module.addObjectFile(output.path(b, b.fmt("{s}/release/libsaltus_iroh.a", .{triple})));
    linkSystem(module, target.result);
    if (needs_sdk) {
        module.addFrameworkPath(.{ .cwd_relative = b.fmt("{s}/System/Library/Frameworks", .{sdk.?}) });
    }
}

fn rustTriple(b: *std.Build, target: std.Target) ?[]const u8 {
    const arch = switch (target.cpu.arch) {
        .x86_64 => "x86_64",
        .aarch64 => "aarch64",
        else => return null,
    };
    const system = switch (target.os.tag) {
        .linux => if (target.abi.isMusl()) "unknown-linux-musl" else "unknown-linux-gnu",
        .windows => if (target.cpu.arch == .x86_64) "pc-windows-gnu" else "pc-windows-gnullvm",
        .macos => "apple-darwin",
        .freebsd => "unknown-freebsd",
        else => return null,
    };
    return b.fmt("{s}-{s}", .{ arch, system });
}

fn linkSystem(module: *std.Build.Module, target: std.Target) void {
    switch (target.os.tag) {
        .linux, .freebsd => {
            module.linkSystemLibrary("unwind", .{});
        },
        .windows => {
            const libraries = [_][]const u8{
                "advapi32", "bcrypt",   "crypt32", "iphlpapi", "kernel32", "ntdll",
                "ole32",    "oleaut32", "secur32", "shell32",  "userenv",  "ws2_32",
            };
            for (libraries) |library| {
                module.linkSystemLibrary(library, .{});
            }
            module.linkSystemLibrary("unwind", .{});
        },
        .macos => {
            module.linkFramework("CoreFoundation", .{});
            module.linkFramework("Security", .{});
            module.linkFramework("SystemConfiguration", .{});
        },
        else => {},
    }
}
