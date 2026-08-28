const std = @import("std");
const Io = std.Io;

pub const Root = struct {
    io: Io,
    pending_abort: Io.File.Atomic.AbortFailureSlot = .{},

    pub fn init(io: Io) Root {
        return .{ .io = io };
    }

    pub fn deinit(root: *Root) void {
        root.resolve();
        root.* = undefined;
    }

    pub fn exit(root: *Root, code: u8) noreturn {
        root.resolve();
        std.process.exit(code);
    }

    pub fn fatal(root: *Root, comptime format: []const u8, args: anytype) noreturn {
        root.resolve();
        std.process.fatal(format, args);
    }

    fn resolve(root: *Root) void {
        for (0..16) |_| {
            if (root.pending_abort.retry(root.io)) return;
        }
        std.process.fatal("atomic cleanup remains pending after {t}: {t}", .{
            root.pending_abort.cause().?,
            root.pending_abort.lastError().?,
        });
    }

    pub fn copyFile(
        root: *Root,
        source_dir: Io.Dir,
        source_path: []const u8,
        destination_dir: Io.Dir,
        destination_path: []const u8,
        options: Io.Dir.CopyFileOptions,
    ) !void {
        if (!root.pending_abort.retry(root.io)) return error.AtomicAbortPending;
        _ = try root.pending_abort.takeValue(
            void,
            try source_dir.copyFile(
                source_path,
                destination_dir,
                destination_path,
                root.io,
                options,
            ),
        );
    }
};
