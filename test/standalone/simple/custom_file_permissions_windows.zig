const std = @import("std");

pub const std_options_FilePermissions = enum(u32) {
    default_file = 0x80,
    _,

    pub const default_dir: @This() = .default_file;
    pub const executable_file: @This() = .default_file;
    pub const has_executable_bit = false;

    pub fn toAttributes(self: @This()) std.os.windows.FILE.ATTRIBUTE {
        return @bitCast(@intFromEnum(self));
    }

    pub fn fromAttributes(attributes: std.os.windows.FILE.ATTRIBUTE) @This() {
        return @enumFromInt(@as(std.os.windows.DWORD, @bitCast(attributes)));
    }
};

pub fn main(init: std.process.Init) !void {
    const Permissions = std.Io.File.Permissions;
    comptime {
        _ = Permissions.default_file;
        _ = Permissions.default_dir;
        _ = Permissions.executable_file;
        _ = Permissions.has_executable_bit;
        _ = Permissions.default_file == Permissions.default_dir;

        const expected: std.os.windows.FILE.ATTRIBUTE = @bitCast(
            @as(std.os.windows.DWORD, 0xffff_ffff),
        );
        const actual = Permissions.fromAttributes(expected).toAttributes();
        if (@as(std.os.windows.DWORD, @bitCast(actual)) !=
            @as(std.os.windows.DWORD, @bitCast(expected)))
        {
            @compileError("custom Windows permissions must preserve every attribute bit");
        }
    }

    const stat = try std.Io.File.stdout().stat(init.io);
    _ = stat.permissions == Permissions.default_file;
    _ = stat.permissions.toAttributes();
}
