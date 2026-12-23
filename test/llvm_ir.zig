pub fn addCases(cases: *tests.LlvmIrContext) void {
    cases.addMatches("nonnull ptr load",
        \\export fn entry(ptr: *i16) i16 {
        \\    return ptr.*;
        \\}
    , &.{
        "ptr nonnull",
        "load i16, ptr %0",
    }, .{});

    cases.addMatches("nonnull ptr store",
        \\export fn entry(ptr: *i16) void {
        \\    ptr.* = 42;
        \\}
    , &.{
        "ptr nonnull",
        "store i16 42, ptr %0",
    }, .{});

    cases.addMatches("unused acquire atomic ptr load",
        \\export fn entry(ptr: *i16) void {
        \\    _ = @atomicLoad(i16, ptr, .acquire);
        \\}
    , &.{
        "load atomic i16, ptr %0 acquire",
    }, .{});

    cases.addMatches("unused unordered atomic volatile ptr load",
        \\export fn entry(ptr: *volatile i16) void {
        \\    _ = @atomicLoad(i16, ptr, .unordered);
        \\}
    , &.{
        "load atomic volatile i16, ptr %0 unordered",
    }, .{});

    cases.addMatches("unused volatile ptr load",
        \\export fn entry(ptr: *volatile i16) void {
        \\    _ = ptr.*;
        \\}
    , &.{
        "load volatile i16, ptr %0",
    }, .{});

    cases.addMatches("dead volatile ptr store",
        \\export fn entry(ptr: *volatile i16) void {
        \\    ptr.* = 123;
        \\    ptr.* = 321;
        \\}
    , &.{
        "store volatile i16 123, ptr %0",
        "store volatile i16 321, ptr %0",
    }, .{});

    cases.addMatches("unused volatile slice load",
        \\export fn entry(ptr: *volatile i16) void {
        \\    entry2(ptr[0..1]);
        \\}
        \\fn entry2(ptr: []volatile i16) void {
        \\    _ = ptr[0];
        \\}
    , &.{
        "load volatile i16, ptr",
    }, .{});

    cases.addMatches("dead volatile slice store",
        \\export fn entry(ptr: *volatile i16) void {
        \\    entry2(ptr[0..1]);
        \\}
        \\fn entry2(ptr: []volatile i16) void {
        \\    ptr[0] = 123;
        \\    ptr[0] = 321;
        \\}
    , &.{
        "store volatile i16 123, ptr",
        "store volatile i16 321, ptr",
    }, .{});

    cases.addMatches("allowzero ptr load",
        \\export fn entry(ptr: *allowzero i16) i16 {
        \\    return ptr.*;
        \\}
    , &.{
        "null_pointer_is_valid",
        "load i16, ptr %0",
    }, .{});

    cases.addMatches("allowzero ptr store",
        \\export fn entry(ptr: *allowzero i16) void {
        \\    ptr.* = 42;
        \\}
    , &.{
        "null_pointer_is_valid",
        "store i16 42, ptr %0",
    }, .{});

    cases.addMatches("allowzero slice load",
        \\export fn entry(ptr: *allowzero i16) i16 {
        \\    return entry2(ptr[0..1]);
        \\}
        \\fn entry2(ptr: []allowzero i16) i16 {
        \\    return ptr[0];
        \\}
    , &.{
        "null_pointer_is_valid",
        "load i16, ptr",
    }, .{});

    cases.addMatches("allowzero slice store",
        \\export fn entry(ptr: *allowzero i16) void {
        \\    entry2(ptr[0..1]);
        \\}
        \\fn entry2(ptr: []allowzero i16) void {
        \\    ptr[0] = 42;
        \\}
    , &.{
        "null_pointer_is_valid",
        "store i16 42, ptr",
    }, .{});

    // LLVM silently drops inline-asm clobber names it cannot resolve, so
    // these tests pin the exact constraint strings that reach LLVM. The
    // trailing `~{dirflag},~{fpsr},~{flags}` on x86 is the unconditional
    // Clang-compatibility clobber set; the leading `~{flags}` is the
    // translated clobber under test.
    cases.addMatches("x86_64 rflags clobber translates to LLVM flags register",
        \\export fn entry() void {
        \\    asm volatile ("nop" ::: .{ .rflags = true });
        \\}
    , &.{
        \\"~{flags},~{dirflag},~{fpsr},~{flags}"
    }, .{ .target = .{ .cpu_arch = .x86_64, .os_tag = .linux, .abi = .gnu } });

    cases.addMatches("x86_64 cc clobber translates to LLVM flags register",
        \\export fn entry() void {
        \\    asm volatile ("nop" ::: .{ .cc = true });
        \\}
    , &.{
        \\"~{flags},~{dirflag},~{fpsr},~{flags}"
    }, .{ .target = .{ .cpu_arch = .x86_64, .os_tag = .linux, .abi = .gnu } });

    // The std.Io.fiber context switch declares an `.rflags = true` clobber;
    // a dropped flags clobber would let LLVM keep a live comparison result
    // in EFLAGS across a fiber suspension point in optimized builds.
    cases.addMatches("x86_64 fiber context switch flags clobber reaches LLVM",
        \\const fiber = @import("std").Io.fiber;
        \\export fn entry(s: *const fiber.Switch) *const fiber.Switch {
        \\    return fiber.contextSwitch(s);
        \\}
    , &.{
        "~{memory},~{dirflag},~{fpcr},~{fpsr},~{mxcsr},~{flags},~{rax},",
    }, .{ .target = .{ .cpu_arch = .x86_64, .os_tag = .linux, .abi = .gnu } });

    cases.addMatches("aarch64 x29/x30 clobbers translate to LLVM fp/lr",
        \\export fn entry() void {
        \\    asm volatile ("nop" ::: .{ .x29 = true, .x30 = true });
        \\}
    , &.{
        \\"~{fp},~{lr}"
    }, .{ .target = .{ .cpu_arch = .aarch64, .os_tag = .linux, .abi = .gnu } });

    cases.addMatches("aarch64 SME tile clobber widens to the za array",
        \\export fn entry() void {
        \\    asm volatile ("nop" ::: .{ .za0d = true });
        \\}
    , &.{
        \\"~{za}"
    }, .{ .target = .{ .cpu_arch = .aarch64, .os_tag = .linux, .abi = .gnu } });

    // To LLVM the address of a thread-local variable is a constant of the function, which it
    // computes once and keeps across a fiber switch. So LLVM must not see a load or store name the
    // variable: its address comes from an `asm`, or from a function which LLVM knows nothing about.
    const threadlocal_load =
        \\threadlocal var counter: u32 = 0;
        \\export fn entry() u32 {
        \\    return counter;
        \\}
    ;
    cases.addMatches("aarch64 ELF threadlocal address is computed at each access", threadlocal_load, &.{
        \\.tlsdesccall ${1}
        ,
        \\"={x0},S,*m,~{x1},~{lr},~{nzcv}"(ptr @test.counter, ptr elementtype(i8) poison)
        ,
        "memory(inaccessiblemem: read)",
    }, .{ .target = .{ .cpu_arch = .aarch64, .os_tag = .linux, .abi = .gnu } });
    // These CPU features say which register holds the thread pointer. In LLVM each of them takes
    // precedence over the ones before it.
    const thread_pointers = [_]std.Target.aarch64.Feature{ .tpidrro_el0, .tpidr_el1, .tpidr_el2, .tpidr_el3 };
    for (thread_pointers, 1..) |register, feature_count| cases.addMatches(
        cases.b.fmt("aarch64 ELF threadlocal address with the thread pointer in {t}", .{register}),
        threadlocal_load,
        cases.b.dupeStrings(&.{cases.b.fmt("mrs x1, {t}\\0A", .{register})}),
        .{ .target = .{
            .cpu_arch = .aarch64,
            .os_tag = .linux,
            .abi = .gnu,
            .cpu_features_add = std.Target.aarch64.featureSet(thread_pointers[0..feature_count]),
        } },
    );
    cases.addMatches("aarch64 Mach-O threadlocal address is computed at each access", threadlocal_load, &.{
        \\ldr x0, [x0, ${1}@TLVPPAGEOFF]
        ,
        \\"={x0},S,*m,~{x16},~{x17},~{lr},~{nzcv}"(ptr @test.counter, ptr elementtype(i8) poison)
        ,
    }, .{ .target = .{ .cpu_arch = .aarch64, .os_tag = .macos } });
    cases.addMatches("threadlocal address is computed at each access, by a call where there is no asm for it", threadlocal_load, &.{
        "define internal fastcc ptr @__zig_thread_local_address_test.counter() #",
        \\call ptr asm "", "=r,0"(ptr @test.counter)
        ,
        " noinline ",
        "memory(inaccessiblemem: read)",
        "call fastcc ptr @__zig_thread_local_address_test.counter()",
    }, .{ .target = .{ .cpu_arch = .x86_64, .os_tag = .linux, .abi = .gnu } });
}

const std = @import("std");
const tests = @import("tests.zig");
