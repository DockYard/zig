const builtin = @import("builtin");
const std = @import("../../std.zig");
const SYS = std.os.linux.SYS;

/// Whether a system call clears registers in which the compiler can keep a value. The kernel
/// preserves the general registers and the low 128 bits of the vector registers. It clears the rest
/// of the vector registers and the predicate registers, which exist only with SVE (the kernel's
/// Documentation/arch/arm64/sve.rst, "System call behaviour").
const clears_sve_state = builtin.cpu.has(.aarch64, .sve) and
    builtin.zig_backend != .stage2_aarch64; // which does not use them

const syscall_clobbers: std.builtin.assembly.Clobbers = .{
    .memory = true,
    .z0 = clears_sve_state,
    .z1 = clears_sve_state,
    .z2 = clears_sve_state,
    .z3 = clears_sve_state,
    .z4 = clears_sve_state,
    .z5 = clears_sve_state,
    .z6 = clears_sve_state,
    .z7 = clears_sve_state,
    .z8 = clears_sve_state,
    .z9 = clears_sve_state,
    .z10 = clears_sve_state,
    .z11 = clears_sve_state,
    .z12 = clears_sve_state,
    .z13 = clears_sve_state,
    .z14 = clears_sve_state,
    .z15 = clears_sve_state,
    .z16 = clears_sve_state,
    .z17 = clears_sve_state,
    .z18 = clears_sve_state,
    .z19 = clears_sve_state,
    .z20 = clears_sve_state,
    .z21 = clears_sve_state,
    .z22 = clears_sve_state,
    .z23 = clears_sve_state,
    .z24 = clears_sve_state,
    .z25 = clears_sve_state,
    .z26 = clears_sve_state,
    .z27 = clears_sve_state,
    .z28 = clears_sve_state,
    .z29 = clears_sve_state,
    .z30 = clears_sve_state,
    .z31 = clears_sve_state,
    .p0 = clears_sve_state,
    .p1 = clears_sve_state,
    .p2 = clears_sve_state,
    .p3 = clears_sve_state,
    .p4 = clears_sve_state,
    .p5 = clears_sve_state,
    .p6 = clears_sve_state,
    .p7 = clears_sve_state,
    .p8 = clears_sve_state,
    .p9 = clears_sve_state,
    .p10 = clears_sve_state,
    .p11 = clears_sve_state,
    .p12 = clears_sve_state,
    .p13 = clears_sve_state,
    .p14 = clears_sve_state,
    .p15 = clears_sve_state,
};

pub fn syscall0(number: SYS) u64 {
    return asm volatile ("svc #0"
        : [ret] "={x0}" (-> u64),
        : [number] "{x8}" (@intFromEnum(number)),
        : syscall_clobbers);
}

pub fn syscall1(number: SYS, arg1: u64) u64 {
    return asm volatile ("svc #0"
        : [ret] "={x0}" (-> u64),
        : [number] "{x8}" (@intFromEnum(number)),
          [arg1] "{x0}" (arg1),
        : syscall_clobbers);
}

pub fn syscall2(number: SYS, arg1: u64, arg2: u64) u64 {
    return asm volatile ("svc #0"
        : [ret] "={x0}" (-> u64),
        : [number] "{x8}" (@intFromEnum(number)),
          [arg1] "{x0}" (arg1),
          [arg2] "{x1}" (arg2),
        : syscall_clobbers);
}

pub fn syscall3(number: SYS, arg1: u64, arg2: u64, arg3: u64) u64 {
    return asm volatile ("svc #0"
        : [ret] "={x0}" (-> u64),
        : [number] "{x8}" (@intFromEnum(number)),
          [arg1] "{x0}" (arg1),
          [arg2] "{x1}" (arg2),
          [arg3] "{x2}" (arg3),
        : syscall_clobbers);
}

pub fn syscall4(number: SYS, arg1: u64, arg2: u64, arg3: u64, arg4: u64) u64 {
    return asm volatile ("svc #0"
        : [ret] "={x0}" (-> u64),
        : [number] "{x8}" (@intFromEnum(number)),
          [arg1] "{x0}" (arg1),
          [arg2] "{x1}" (arg2),
          [arg3] "{x2}" (arg3),
          [arg4] "{x3}" (arg4),
        : syscall_clobbers);
}

pub fn syscall5(number: SYS, arg1: u64, arg2: u64, arg3: u64, arg4: u64, arg5: u64) u64 {
    return asm volatile ("svc #0"
        : [ret] "={x0}" (-> u64),
        : [number] "{x8}" (@intFromEnum(number)),
          [arg1] "{x0}" (arg1),
          [arg2] "{x1}" (arg2),
          [arg3] "{x2}" (arg3),
          [arg4] "{x3}" (arg4),
          [arg5] "{x4}" (arg5),
        : syscall_clobbers);
}

pub fn syscall6(
    number: SYS,
    arg1: u64,
    arg2: u64,
    arg3: u64,
    arg4: u64,
    arg5: u64,
    arg6: u64,
) u64 {
    return asm volatile ("svc #0"
        : [ret] "={x0}" (-> u64),
        : [number] "{x8}" (@intFromEnum(number)),
          [arg1] "{x0}" (arg1),
          [arg2] "{x1}" (arg2),
          [arg3] "{x2}" (arg3),
          [arg4] "{x3}" (arg4),
          [arg5] "{x4}" (arg5),
          [arg6] "{x5}" (arg6),
        : syscall_clobbers);
}

pub fn clone() callconv(.naked) u64 {
    // __clone(func, stack, flags, arg, ptid, tls, ctid)
    //         x0,   x1,    w2,    x3,  x4,   x5,  x6
    //
    // syscall(SYS_clone, flags, stack, ptid, tls, ctid)
    //         x8,        x0,    x1,    x2,   x3,  x4
    asm volatile (
        \\      // align stack and save func,arg
        \\      and x1,x1,#-16
        \\      stp x0,x3,[x1,#-16]!
        \\
        \\      // syscall
        \\      uxtw x0,w2
        \\      mov x2,x4
        \\      mov x3,x5
        \\      mov x4,x6
        \\      mov x8,#220 // SYS_clone
        \\      svc #0
        \\
        \\      cbz x0,1f
        \\      // parent
        \\      ret
        \\
        \\      // child
        \\1:
    );
    if (builtin.unwind_tables != .none or !builtin.strip_debug_info) asm volatile (
        \\     .cfi_undefined lr
    );
    asm volatile (
        \\      mov fp, 0
        \\      mov lr, 0
        \\
        \\      ldp x1,x0,[sp],#16
        \\      blr x1
        \\      mov x8,#93 // SYS_exit
        \\      svc #0
    );
}

pub const restore = restore_rt;

pub fn restore_rt() callconv(.naked) noreturn {
    switch (builtin.zig_backend) {
        .stage2_c => asm volatile (
            \\ mov x8, %[number]
            \\ svc #0
            :
            : [number] "i" (@intFromEnum(SYS.rt_sigreturn)),
        ),
        else => asm volatile (
            \\ svc #0
            :
            : [number] "{x8}" (@intFromEnum(SYS.rt_sigreturn)),
        ),
    }
}

pub const VDSO = struct {
    pub const CGT_SYM = "__kernel_clock_gettime";
    pub const CGT_VER = "LINUX_2.6.39";
};

pub const time_t = i64;
