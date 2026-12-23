const std = @import("std");

/// What LLVM prints for an `asm` which clobbers x18 where LLVM reserves that register.
const reserved_x18_warning =
    \\warning: inline asm clobber list contains reserved registers: X18
    \\note: Reserved registers on the clobber list may not be preserved across the asm statement, and clobbering them may lead to undefined behaviour.
    \\
;

pub fn build(b: *std.Build) void {
    const test_step = b.step("test", "Test it");
    b.default_step = test_step;

    for ([_]struct { target: []const u8, cpu: []const u8 = "baseline", x18_is_reserved: bool }{
        .{ .target = "aarch64-freebsd", .x18_is_reserved = false },
        .{ .target = "aarch64-freestanding", .x18_is_reserved = false },
        .{ .target = "aarch64-linux-gnu", .x18_is_reserved = false },
        .{ .target = "aarch64-linux-musl", .x18_is_reserved = false },
        .{ .target = "aarch64-netbsd", .x18_is_reserved = false },
        .{ .target = "aarch64-openbsd", .x18_is_reserved = false },
        // A CPU with the scalable vector extension.
        .{ .target = "aarch64-linux-gnu", .cpu = "neoverse_v1", .x18_is_reserved = false },
        .{ .target = "aarch64-linux-gnu", .cpu = "baseline+reserve_x18", .x18_is_reserved = true },
        .{ .target = "aarch64-driverkit", .x18_is_reserved = true },
        .{ .target = "aarch64-fuchsia", .x18_is_reserved = true },
        .{ .target = "aarch64-ios", .x18_is_reserved = true },
        .{ .target = "aarch64-linux-android", .x18_is_reserved = true },
        .{ .target = "aarch64-linux-ohos", .x18_is_reserved = true },
        .{ .target = "aarch64-maccatalyst", .x18_is_reserved = true },
        .{ .target = "aarch64-macos", .x18_is_reserved = true },
        .{ .target = "aarch64-tvos", .x18_is_reserved = true },
        .{ .target = "aarch64-uefi", .x18_is_reserved = true },
        .{ .target = "aarch64-visionos", .x18_is_reserved = true },
        .{ .target = "aarch64-watchos", .x18_is_reserved = true },
        .{ .target = "aarch64-windows-gnu", .x18_is_reserved = true },
        .{ .target = "aarch64-windows-msvc", .x18_is_reserved = true },
    }) |case| {
        const options = b.addOptions();
        options.addOption(bool, "x18_is_reserved", case.x18_is_reserved);

        for ([_]struct { root_source_file: []const u8, stderr: []const u8 }{
            // LLVM confirms what the table says about the target ...
            .{ .root_source_file = "clobber_x18.zig", .stderr = if (case.x18_is_reserved) reserved_x18_warning else "" },
            // ... the switch names exactly the registers which follow from it, and LLVM reserves
            // none of the registers it names.
            .{ .root_source_file = "context_switch.zig", .stderr = "" },
        }) |object| {
            const build_obj = b.addSystemCommand(&.{ b.graph.zig_exe, "build-obj", "-OReleaseFast" });
            // The library under test, which is not always the one that is installed with zig_exe.
            build_obj.addArgs(&.{ "--zig-lib-dir", b.graph.zig_lib_directory.path orelse "." });
            build_obj.setName(b.fmt("build-obj {s} for {s} ({s})", .{ object.root_source_file, case.target, case.cpu }));
            build_obj.addArgs(&.{ "-target", case.target, b.fmt("-mcpu={s}", .{case.cpu}), "--dep", "options" });
            build_obj.addPrefixedFileArg("-Mroot=", b.path(object.root_source_file));
            build_obj.addPrefixedFileArg("-Moptions=", options.getOutput());
            _ = build_obj.addPrefixedOutputFileArg("-femit-bin=", "main.o");
            build_obj.expectStdErrEqual(object.stderr);
            test_step.dependOn(&build_obj.step);
        }
    }
}
