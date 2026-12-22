export fn clobberX18() void {
    // LLVM does not check the clobbers of an empty `asm`.
    asm volatile ("nop" ::: .{ .x18 = true });
}
