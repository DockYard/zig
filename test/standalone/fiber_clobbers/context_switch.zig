const std = @import("std");
const fiber = std.Io.fiber;
const x18_is_reserved = @import("options").x18_is_reserved;

comptime {
    @setEvalBranchQuota(100_000);
    for (0..31) |number| {
        const name = std.fmt.comptimePrint("x{d}", .{number});
        const expected = switch (number) {
            18 => !x18_is_reserved,
            29 => false, // the frame pointer, which the switch saves and restores
            else => true,
        };
        if (@field(fiber.aarch64_clobbers, name) != expected) @compileError(name ++
            if (expected) " can hold a value across the switch but is not listed" else " is listed but is not clobbered");
    }
    if (!fiber.aarch64_clobbers.nzcv) @compileError("a comparison can be used across the switch but nzcv is not listed");
}

export fn contextSwitch(message: *const fiber.Switch) *const fiber.Switch {
    return fiber.contextSwitch(message);
}
