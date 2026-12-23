const std = @import("std");
const fiber = std.Io.fiber;
const x18_is_reserved = @import("options").x18_is_reserved;

comptime {
    @setEvalBranchQuota(100_000);
    for (0..31) |number| switch (number) {
        // The message goes in and comes out in x1, and an operand must not be a clobber: LLVM takes
        // a clobber to be overwritten before the `asm` reads its operands, and drops the
        // instruction which puts the message there.
        1 => if (fiber.aarch64_clobbers.x1) @compileError("x1 is an operand of the switch but is listed"),
        18 => if (!x18_is_reserved) expectListed("x18") else if (fiber.aarch64_clobbers.x18)
            @compileError("x18 is reserved but is listed"),
        29 => if (fiber.aarch64_clobbers.x29) @compileError("the switch restores x29, the frame pointer, but it is listed"),
        else => expectListed(std.fmt.comptimePrint("x{d}", .{number})),
    };
    for (0..32) |number| expectListed(std.fmt.comptimePrint("z{d}", .{number}));
    for (0..16) |number| expectListed(std.fmt.comptimePrint("p{d}", .{number}));
    expectListed("nzcv"); // the compiler keeps the outcome of a comparison there
}

fn expectListed(comptime name: []const u8) void {
    if (!@field(fiber.aarch64_clobbers, name)) @compileError(name ++ " can hold a value across the switch but is not listed");
}

export fn contextSwitch(message: *const fiber.Switch) *const fiber.Switch {
    return fiber.contextSwitch(message);
}
