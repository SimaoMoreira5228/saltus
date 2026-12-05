const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const bale = b.dependency("bale", .{
        .target = target,
        .optimize = optimize,
        .sodium = true,
    });
    const module = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
    });
    module.addImport("bale", bale.module("bale"));
    module.addImport("sodium", bale.module("sodium"));
    addQrCode(b, module, target, optimize);

    const executable = b.addExecutable(.{ .name = "saltus", .root_module = module });
    b.installArtifact(executable);

    const run = b.addRunArtifact(executable);
    run.addPassthruArgs();
    b.step("run", "Run saltus").dependOn(&run.step);

    const tests = b.addTest(.{ .root_module = module });
    b.step("test", "Run unit tests").dependOn(&b.addRunArtifact(tests).step);
}

fn addQrCode(
    b: *std.Build,
    module: *std.Build.Module,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.Optimize,
) void {
    const sources = b.dependency("qrcodegen", .{});
    const declarations = b.addTranslateC(.{
        .root_source_file = sources.path("c/qrcodegen.h"),
        .target = target,
        .optimize = optimize,
    });
    module.addImport("qrcodegen", declarations.createModule());
    module.addCSourceFile(.{ .file = sources.path("c/qrcodegen.c") });
}
