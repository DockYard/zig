const std = @import("std");

// Pins the `<float.h>` `__need_infinity_nan` protocol from LLVM commit
// 38473c5d35 ("[clang][headers] Need a way for math.h to share the definitions
// of INIFINITY and NAN with float.h") and the libc++ `<float.h>` removal from
// LLVM commit 501645cbeb that lets the protocol reach Clang's header under
// libc++. The macOS 27 SDK's `<math.h>` relies on this protocol for `INFINITY`
// and `NAN` whenever Clang modules are available, which includes every C++20
// and later translation unit, such as libc++'s own sources.
pub fn build(b: *std.Build) void {
    const test_step = b.step("test", "Test the <float.h> __need_infinity_nan protocol");
    b.default_step = test_step;

    const target = b.graph.host;

    for ([_][]const u8{ "-std=c99", "-std=c23" }, [_][]const u8{ "need_infinity_nan_c99", "need_infinity_nan_c23" }) |std_flag, name| {
        const c_mod = b.createModule(.{
            .target = target,
            .optimize = .Debug,
            .link_libc = true,
        });
        c_mod.addCSourceFiles(.{
            .files = &.{ "need_request.c", "plain_include.c" },
            .flags = &.{std_flag},
        });
        const exe = b.addExecutable(.{ .name = name, .root_module = c_mod });
        const run = b.addRunArtifact(exe);
        run.expectExitCode(0);
        test_step.dependOn(&run.step);
    }

    const cpp_mod = b.createModule(.{
        .target = target,
        .optimize = .Debug,
        .link_libcpp = true,
    });
    cpp_mod.addCSourceFile(.{ .file = b.path("need_request.cpp"), .flags = &.{"-std=c++23"} });
    const cpp_exe = b.addExecutable(.{ .name = "need_infinity_nan_cpp23", .root_module = cpp_mod });
    const cpp_run = b.addRunArtifact(cpp_exe);
    cpp_run.expectExitCode(0);
    test_step.dependOn(&cpp_run.step);
}
