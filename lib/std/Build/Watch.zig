const builtin = @import("builtin");

const std = @import("../std.zig");
const Io = std.Io;
const Step = std.Build.Step;
const Allocator = std.mem.Allocator;
const assert = std.debug.assert;
const fatal = std.process.fatal;
const Watch = @This();
const FsEvents = @import("Watch/FsEvents.zig");

os: Os,
/// The number to show as the number of directories being watched.
dir_count: usize,
// These fields are common to most implementations so are kept here for simplicity.
// They are `undefined` on implementations which do not utilize then.
dir_table: DirTable,
generation: Generation,

pub const have_impl = Os != void;

/// Key is the directory to watch which contains one or more files we are
/// interested in noticing changes to.
///
/// Value is generation.
const DirTable = std.ArrayHashMapUnmanaged(Cache.Path, void, Cache.Path.TableAdapter, false);

/// Special key of "." means any changes in this directory trigger the steps.
const ReactionSet = std.StringArrayHashMapUnmanaged(StepSet);
const StepSet = std.AutoArrayHashMapUnmanaged(*Step, Generation);

const Generation = u8;

const Hash = std.hash.Wyhash;
const Cache = std.Build.Cache;

const Os = switch (builtin.os.tag) {
    .linux => struct {
        const posix = std.posix;

        /// Keyed differently but indexes correspond 1:1 with `dir_table`.
        handle_table: HandleTable,
        /// fanotify file descriptors are keyed by mount id since marks
        /// are limited to a single filesystem.
        poll_fds: std.AutoArrayHashMapUnmanaged(MountId, posix.pollfd),

        const MountId = i32;
        const HandleTable = std.ArrayHashMapUnmanaged(FileHandle, struct { mount_id: MountId, reaction_set: ReactionSet }, FileHandle.Adapter, false);

        const fan_mask: std.os.linux.fanotify.MarkMask = .{
            .CLOSE_WRITE = true,
            .CREATE = true,
            .DELETE = true,
            .DELETE_SELF = true,
            .EVENT_ON_CHILD = true,
            .MOVED_FROM = true,
            .MOVED_TO = true,
            .MOVE_SELF = true,
            .ONDIR = true,
        };

        const FileHandle = struct {
            handle: *align(1) std.os.linux.file_handle,

            fn clone(lfh: FileHandle, gpa: Allocator) Allocator.Error!FileHandle {
                const bytes = lfh.slice();
                const new_ptr = try gpa.alignedAlloc(
                    u8,
                    .of(std.os.linux.file_handle),
                    @sizeOf(std.os.linux.file_handle) + bytes.len,
                );
                const new_header: *std.os.linux.file_handle = @ptrCast(new_ptr);
                new_header.* = lfh.handle.*;
                const new: FileHandle = .{ .handle = new_header };
                @memcpy(new.slice(), lfh.slice());
                return new;
            }

            fn destroy(lfh: FileHandle, gpa: Allocator) void {
                const ptr: [*]u8 = @ptrCast(lfh.handle);
                const allocated_slice = ptr[0 .. @sizeOf(std.os.linux.file_handle) + lfh.handle.handle_bytes];
                return gpa.free(allocated_slice);
            }

            fn slice(lfh: FileHandle) []u8 {
                const ptr: [*]u8 = &lfh.handle.f_handle;
                return ptr[0..lfh.handle.handle_bytes];
            }

            const Adapter = struct {
                pub fn hash(self: Adapter, a: FileHandle) u32 {
                    _ = self;
                    const unsigned_type: u32 = @bitCast(a.handle.handle_type);
                    return @truncate(Hash.hash(unsigned_type, a.slice()));
                }
                pub fn eql(self: Adapter, a: FileHandle, b: FileHandle, b_index: usize) bool {
                    _ = self;
                    _ = b_index;
                    return a.handle.handle_type == b.handle.handle_type and std.mem.eql(u8, a.slice(), b.slice());
                }
            };
        };

        fn init(cwd_path: []const u8) !Watch {
            _ = cwd_path;
            return .{
                .dir_table = .{},
                .dir_count = 0,
                .os = switch (builtin.os.tag) {
                    .linux => .{
                        .handle_table = .{},
                        .poll_fds = .{},
                    },
                    else => {},
                },
                .generation = 0,
            };
        }

        fn getDirHandle(gpa: Allocator, path: std.Build.Cache.Path, mount_id: *MountId) !FileHandle {
            var file_handle_buffer: [@sizeOf(std.os.linux.file_handle) + 128]u8 align(@alignOf(std.os.linux.file_handle)) = undefined;
            var buf: [std.fs.max_path_bytes]u8 = undefined;
            const adjusted_path = if (path.sub_path.len == 0) "./" else std.fmt.bufPrint(&buf, "{s}/", .{
                path.sub_path,
            }) catch return error.NameTooLong;
            const stack_ptr: *std.os.linux.file_handle = @ptrCast(&file_handle_buffer);
            stack_ptr.handle_bytes = file_handle_buffer.len - @sizeOf(std.os.linux.file_handle);
            try posix.name_to_handle_at(path.root_dir.handle.handle, adjusted_path, stack_ptr, mount_id, std.os.linux.AT.HANDLE_FID);
            const stack_lfh: FileHandle = .{ .handle = stack_ptr };
            return stack_lfh.clone(gpa);
        }

        fn markDirtySteps(w: *Watch, gpa: Allocator, fan_fd: posix.fd_t) !bool {
            const fanotify = std.os.linux.fanotify;
            const M = fanotify.event_metadata;
            var events_buf: [256 + 4096]u8 = undefined;
            var any_dirty = false;
            while (true) {
                var len = posix.read(fan_fd, &events_buf) catch |err| switch (err) {
                    error.WouldBlock => return any_dirty,
                    else => |e| return e,
                };
                var meta: [*]align(1) M = @ptrCast(&events_buf);
                while (len >= @sizeOf(M) and meta[0].event_len >= @sizeOf(M) and meta[0].event_len <= len) : ({
                    len -= meta[0].event_len;
                    meta = @ptrCast(@as([*]u8, @ptrCast(meta)) + meta[0].event_len);
                }) {
                    assert(meta[0].vers == M.VERSION);
                    if (meta[0].mask.Q_OVERFLOW) {
                        any_dirty = true;
                        std.log.warn("file system watch queue overflowed; falling back to fstat", .{});
                        markAllFilesDirty(w, gpa);
                        return true;
                    }
                    const fid: *align(1) fanotify.event_info_fid = @ptrCast(meta + 1);
                    switch (fid.hdr.info_type) {
                        .DFID_NAME => {
                            const file_handle: *align(1) std.os.linux.file_handle = @ptrCast(&fid.handle);
                            const file_name_z: [*:0]u8 = @ptrCast((&file_handle.f_handle).ptr + file_handle.handle_bytes);
                            const file_name = std.mem.span(file_name_z);
                            const lfh: FileHandle = .{ .handle = file_handle };
                            if (w.os.handle_table.getPtr(lfh)) |value| {
                                if (value.reaction_set.getPtr(".")) |glob_set|
                                    any_dirty = markStepSetDirty(gpa, glob_set, any_dirty);
                                if (value.reaction_set.getPtr(file_name)) |step_set|
                                    any_dirty = markStepSetDirty(gpa, step_set, any_dirty);
                            }
                        },
                        else => |t| std.log.warn("unexpected fanotify event '{s}'", .{@tagName(t)}),
                    }
                }
            }
        }

        fn update(w: *Watch, gpa: Allocator, steps: []const *Step) !void {
            // Add missing marks and note persisted ones.
            for (steps) |step| {
                for (step.inputs.table.keys(), step.inputs.table.values()) |path, *files| {
                    const reaction_set = rs: {
                        const gop = try w.dir_table.getOrPut(gpa, path);
                        if (!gop.found_existing) {
                            var mount_id: MountId = undefined;
                            const dir_handle = getDirHandle(gpa, path, &mount_id) catch |err| switch (err) {
                                error.FileNotFound => {
                                    std.debug.assert(w.dir_table.swapRemove(path));
                                    continue;
                                },
                                else => return err,
                            };
                            const fan_fd = blk: {
                                const fd_gop = try w.os.poll_fds.getOrPut(gpa, mount_id);
                                if (!fd_gop.found_existing) {
                                    const fan_fd = std.posix.fanotify_init(.{
                                        .CLASS = .NOTIF,
                                        .CLOEXEC = true,
                                        .NONBLOCK = true,
                                        .REPORT_NAME = true,
                                        .REPORT_DIR_FID = true,
                                        .REPORT_FID = true,
                                        .REPORT_TARGET_FID = true,
                                    }, 0) catch |err| switch (err) {
                                        error.UnsupportedFlags => fatal("fanotify_init failed due to old kernel; requires 5.17+", .{}),
                                        else => |e| return e,
                                    };
                                    fd_gop.value_ptr.* = .{
                                        .fd = fan_fd,
                                        .events = std.posix.POLL.IN,
                                        .revents = undefined,
                                    };
                                }
                                break :blk fd_gop.value_ptr.*.fd;
                            };
                            // `dir_handle` may already be present in the table in
                            // the case that we have multiple Cache.Path instances
                            // that compare inequal but ultimately point to the same
                            // directory on the file system.
                            // In such case, we must revert adding this directory, but keep
                            // the additions to the step set.
                            const dh_gop = try w.os.handle_table.getOrPut(gpa, dir_handle);
                            if (dh_gop.found_existing) {
                                _ = w.dir_table.pop();
                            } else {
                                assert(dh_gop.index == gop.index);
                                dh_gop.value_ptr.* = .{ .mount_id = mount_id, .reaction_set = .{} };
                                posix.fanotify_mark(fan_fd, .{
                                    .ADD = true,
                                    .ONLYDIR = true,
                                }, fan_mask, path.root_dir.handle.handle, path.subPathOrDot()) catch |err| {
                                    fatal("unable to watch {f}: {s}", .{ path, @errorName(err) });
                                };
                            }
                            break :rs &dh_gop.value_ptr.reaction_set;
                        }
                        break :rs &w.os.handle_table.values()[gop.index].reaction_set;
                    };
                    for (files.items) |basename| {
                        const gop = try reaction_set.getOrPut(gpa, basename);
                        if (!gop.found_existing) gop.value_ptr.* = .{};
                        try gop.value_ptr.put(gpa, step, w.generation);
                    }
                }
            }

            {
                // Remove marks for files that are no longer inputs.
                var i: usize = 0;
                while (i < w.os.handle_table.entries.len) {
                    {
                        const reaction_set = &w.os.handle_table.values()[i].reaction_set;
                        var step_set_i: usize = 0;
                        while (step_set_i < reaction_set.entries.len) {
                            const step_set = &reaction_set.values()[step_set_i];
                            var dirent_i: usize = 0;
                            while (dirent_i < step_set.entries.len) {
                                const generations = step_set.values();
                                if (generations[dirent_i] == w.generation) {
                                    dirent_i += 1;
                                    continue;
                                }
                                step_set.swapRemoveAt(dirent_i);
                            }
                            if (step_set.entries.len > 0) {
                                step_set_i += 1;
                                continue;
                            }
                            reaction_set.swapRemoveAt(step_set_i);
                        }
                        if (reaction_set.entries.len > 0) {
                            i += 1;
                            continue;
                        }
                    }

                    const path = w.dir_table.keys()[i];

                    const mount_id = w.os.handle_table.values()[i].mount_id;
                    const fan_fd = w.os.poll_fds.getEntry(mount_id).?.value_ptr.fd;
                    posix.fanotify_mark(fan_fd, .{
                        .REMOVE = true,
                        .ONLYDIR = true,
                    }, fan_mask, path.root_dir.handle.handle, path.subPathOrDot()) catch |err| switch (err) {
                        error.FileNotFound => {}, // Expected, harmless.
                        else => |e| std.log.warn("unable to unwatch '{f}': {s}", .{ path, @errorName(e) }),
                    };

                    w.dir_table.swapRemoveAt(i);
                    w.os.handle_table.swapRemoveAt(i);
                }
                w.generation +%= 1;
            }
            w.dir_count = w.dir_table.count();
        }

        fn wait(w: *Watch, gpa: Allocator, io: Io, timeout: Timeout) !WaitResult {
            _ = io;
            const events_len = try std.posix.poll(w.os.poll_fds.values(), timeout.to_i32_ms());
            if (events_len == 0)
                return .timeout;
            for (w.os.poll_fds.values()) |poll_fd| {
                if (poll_fd.revents & std.posix.POLL.IN == std.posix.POLL.IN and try markDirtySteps(w, gpa, poll_fd.fd))
                    return .dirty;
            }
            return .clean;
        }
    },
    .windows => struct {
        const windows = std.os.windows;

        /// Keyed differently but indexes correspond 1:1 with `dir_table`.
        handle_table: std.ArrayHashMapUnmanaged(*Directory, void, Directory.TableAdapter, false),
        ready_dirs: std.DoublyLinkedList,

        const FileId = struct {
            volumeSerialNumber: windows.ULONG,
            indexNumber: windows.LARGE_INTEGER,
        };

        const Directory = struct {
            reaction_set: ReactionSet,
            id: FileId,
            file: Io.File,
            state: enum { idle, listening, ready },
            iosb: windows.IO_STATUS_BLOCK,
            // 64 KB is the packet size limit when monitoring over a network.
            // https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-readdirectorychangesw#remarks
            buffer: [64 * 1024]u8 align(@alignOf(windows.FILE.NOTIFY.INFORMATION)),
            ready_node: std.DoublyLinkedList.Node,

            /// Start listening for events, buffer field will be overwritten eventually.
            fn startListening(dir: *Directory, w: *Watch) !void {
                assert(dir.file.flags.nonblocking);
                assert(dir.state == .idle);
                switch (windows.ntdll.NtNotifyChangeDirectoryFileEx(
                    dir.file.handle,
                    null,
                    &notifyApc,
                    w,
                    &dir.iosb,
                    &dir.buffer,
                    dir.buffer.len,
                    .{
                        .FILE_NAME = true,
                        .DIR_NAME = true,
                        .SIZE = true,
                        .LAST_WRITE = true,
                        .CREATION = true,
                    },
                    .FALSE,
                    .Notify,
                )) {
                    .SUCCESS, .PENDING => dir.state = .listening,
                    .ILLEGAL_FUNCTION => return error.ReadDirectoryChangesUnsupported,
                    else => |status| return windows.unexpectedStatus(status),
                }
            }

            fn notifyApc(apc_context: ?*anyopaque, iosb: *windows.IO_STATUS_BLOCK, _: windows.ULONG) align(std.Io.Threaded.apc_align) callconv(.winapi) void {
                const w: *Watch = @ptrCast(@alignCast(apc_context));
                const dir: *Directory = @fieldParentPtr("iosb", iosb);
                assert(iosb.u.Status != .PENDING);
                assert(dir.state == .listening);
                w.os.ready_dirs.append(&dir.ready_node);
                dir.state = .ready;
            }

            fn init(gpa: Allocator, path: Cache.Path) !*Directory {
                // The following code is a drawn out NtCreateFile call. (mostly adapted from Io.Dir.makeOpenDirAccessMaskW)
                // It's necessary in order to get the specific flags that are required when calling ReadDirectoryChangesW.
                var dir_handle: windows.HANDLE = undefined;
                const root_fd = path.root_dir.handle.handle;
                const sub_path = path.subPathOrDot();
                const sub_path_w = try Io.Threaded.sliceToPrefixedFileW(root_fd, sub_path, .{}); // TODO eliminate this call
                var iosb: windows.IO_STATUS_BLOCK = undefined;
                switch (windows.ntdll.NtCreateFile(
                    &dir_handle,
                    .{
                        .SPECIFIC = .{ .FILE_DIRECTORY = .{
                            .LIST = true,
                        } },
                        .STANDARD = .{ .SYNCHRONIZE = true },
                        .GENERIC = .{ .READ = true },
                    },
                    &.{
                        .RootDirectory = if (std.fs.path.isAbsoluteWindowsW(sub_path_w.span())) null else root_fd,
                        .ObjectName = @constCast(&sub_path_w.string()),
                    },
                    &iosb,
                    null,
                    .{},
                    .VALID_FLAGS,
                    .OPEN,
                    .{
                        .DIRECTORY_FILE = true,
                        .IO = .ASYNCHRONOUS,
                        .OPEN_FOR_BACKUP_INTENT = true,
                    },
                    null,
                    0,
                )) {
                    .SUCCESS => {},
                    .OBJECT_NAME_INVALID => return error.BadPathName,
                    .OBJECT_NAME_NOT_FOUND => return error.FileNotFound,
                    .OBJECT_NAME_COLLISION => return error.PathAlreadyExists,
                    .OBJECT_PATH_NOT_FOUND => return error.FileNotFound,
                    .NOT_A_DIRECTORY => return error.NotDir,
                    // This can happen if the directory has 'List folder contents' permission set to 'Deny'
                    .ACCESS_DENIED => return error.AccessDenied,
                    .INVALID_PARAMETER => unreachable,
                    else => |rc| return windows.unexpectedStatus(rc),
                }
                assert(dir_handle != windows.INVALID_HANDLE_VALUE);
                errdefer windows.CloseHandle(dir_handle);

                const dir_id = try getFileId(dir_handle);

                const dir = try gpa.create(Directory);
                dir.* = .{
                    .reaction_set = .empty,
                    .id = dir_id,
                    .file = .{ .handle = dir_handle, .flags = .{ .nonblocking = true } },
                    .state = .idle,
                    .iosb = undefined,
                    .buffer = undefined,
                    .ready_node = undefined,
                };
                return dir;
            }

            fn deinit(dir: *Directory, gpa: Allocator, w: *Watch) void {
                state: switch (dir.state) {
                    .idle => {},
                    .listening => {
                        var cancel_iosb: windows.IO_STATUS_BLOCK = undefined;
                        _ = windows.ntdll.NtCancelIoFileEx(dir.file.handle, &dir.iosb, &cancel_iosb);
                        while (switch (dir.state) {
                            .idle => unreachable,
                            .listening => true,
                            .ready => false,
                        }) Io.Threaded.waitForApcOrAlert();
                        continue :state .ready;
                    },
                    .ready => w.os.ready_dirs.remove(&dir.ready_node),
                }
                windows.CloseHandle(dir.file.handle);
                gpa.destroy(dir);
            }

            /// Useful to make `*Directory` a key in `std.ArrayHashMap`.
            const TableAdapter = struct {
                pub fn hash(_: TableAdapter, lhs_dir: *Directory) u32 {
                    return @truncate(Hash.hash(lhs_dir.id.volumeSerialNumber, @ptrCast(&lhs_dir.id.indexNumber)));
                }
                pub fn eql(_: TableAdapter, lhs_dir: *Directory, rhs_dir: *Directory, rhs_index: usize) bool {
                    _ = rhs_index;
                    return lhs_dir.id.volumeSerialNumber == rhs_dir.id.volumeSerialNumber and
                        lhs_dir.id.indexNumber == rhs_dir.id.indexNumber;
                }
            };
        };

        fn init(cwd_path: []const u8) !Watch {
            _ = cwd_path;
            return .{
                .dir_table = .{},
                .dir_count = 0,
                .os = switch (builtin.os.tag) {
                    .windows => .{
                        .handle_table = .empty,
                        .ready_dirs = .{},
                    },
                    else => {},
                },
                .generation = 0,
            };
        }

        fn getFileId(handle: windows.HANDLE) !FileId {
            var file_id: FileId = undefined;
            var io_status: windows.IO_STATUS_BLOCK = undefined;
            var volume_info: windows.FILE.FS_VOLUME_INFORMATION = undefined;
            switch (windows.ntdll.NtQueryVolumeInformationFile(
                handle,
                &io_status,
                &volume_info,
                @sizeOf(windows.FILE.FS_VOLUME_INFORMATION),
                .Volume,
            )) {
                .SUCCESS => {},
                // Buffer overflow here indicates that there is more information available than was able to be stored in the buffer
                // size provided. This is treated as success because the type of variable-length information that this would be relevant for
                // (name, volume name, etc) we don't care about.
                .BUFFER_OVERFLOW => {},
                else => |rc| return windows.unexpectedStatus(rc),
            }
            file_id.volumeSerialNumber = volume_info.VolumeSerialNumber;
            var internal_info: windows.FILE.INTERNAL_INFORMATION = undefined;
            switch (windows.ntdll.NtQueryInformationFile(
                handle,
                &io_status,
                &internal_info,
                @sizeOf(windows.FILE.INTERNAL_INFORMATION),
                .Internal,
            )) {
                .SUCCESS => {},
                else => |rc| return windows.unexpectedStatus(rc),
            }
            file_id.indexNumber = internal_info.IndexNumber;
            return file_id;
        }

        fn markDirtySteps(w: *Watch, gpa: Allocator, dir: *Directory) !bool {
            var any_dirty = false;
            const bytes_returned = dir.iosb.Information;
            if (bytes_returned == 0) {
                std.log.warn("file system watch queue overflowed; falling back to fstat", .{});
                markAllFilesDirty(w, gpa);
                try dir.startListening(w);
                return true;
            }
            var file_name_buf: [std.fs.max_path_bytes]u8 = undefined;
            var offset: usize = 0;
            while (true) {
                const notify: *windows.FILE.NOTIFY.INFORMATION = @ptrCast(@alignCast(&dir.buffer[offset]));
                const file_name = file_name_buf[0..std.unicode.wtf16LeToWtf8(&file_name_buf, notify.fileName())];
                if (dir.reaction_set.getPtr(".")) |glob_set|
                    any_dirty = markStepSetDirty(gpa, glob_set, any_dirty);
                if (dir.reaction_set.getPtr(file_name)) |step_set|
                    any_dirty = markStepSetDirty(gpa, step_set, any_dirty);
                if (notify.NextEntryOffset == 0)
                    break;

                offset += notify.NextEntryOffset;
            }

            // We call this now since at this point we have finished reading dir.buffer.
            try dir.startListening(w);
            return any_dirty;
        }

        fn update(w: *Watch, gpa: Allocator, steps: []const *Step) !void {
            // Add missing marks and note persisted ones.
            for (steps) |step| {
                for (step.inputs.table.keys(), step.inputs.table.values()) |path, *files| {
                    const dir = dir: {
                        const gop = try w.dir_table.getOrPut(gpa, path);
                        if (!gop.found_existing) {
                            const dir: *Directory = try .init(gpa, path);
                            errdefer dir.deinit(gpa, w);
                            // `dir.id` may already be present in the table in
                            // the case that we have multiple Cache.Path instances
                            // that compare inequal but ultimately point to the same
                            // directory on the file system.
                            // In such case, we must revert adding this directory, but keep
                            // the additions to the step set.
                            const dh_gop = try w.os.handle_table.getOrPut(gpa, dir);
                            if (dh_gop.found_existing) {
                                dir.deinit(gpa, w);
                                _ = w.dir_table.pop();
                                break :dir w.os.handle_table.keys()[dh_gop.index];
                            } else {
                                assert(dh_gop.index == gop.index);
                                try dir.startListening(w);
                                break :dir dir;
                            }
                        }
                        break :dir w.os.handle_table.keys()[gop.index];
                    };
                    for (files.items) |basename| {
                        const gop = try dir.reaction_set.getOrPut(gpa, basename);
                        if (!gop.found_existing) gop.value_ptr.* = .{};
                        try gop.value_ptr.put(gpa, step, w.generation);
                    }
                }
            }

            {
                // Remove marks for files that are no longer inputs.
                var i: usize = 0;
                while (i < w.os.handle_table.entries.len) {
                    const dir = w.os.handle_table.keys()[i];
                    {
                        var step_set_i: usize = 0;
                        while (step_set_i < dir.reaction_set.entries.len) {
                            const step_set = &dir.reaction_set.values()[step_set_i];
                            var dirent_i: usize = 0;
                            while (dirent_i < step_set.entries.len) {
                                const generations = step_set.values();
                                if (generations[dirent_i] == w.generation) {
                                    dirent_i += 1;
                                    continue;
                                }
                                step_set.swapRemoveAt(dirent_i);
                            }
                            if (step_set.entries.len > 0) {
                                step_set_i += 1;
                                continue;
                            }
                            dir.reaction_set.swapRemoveAt(step_set_i);
                        }
                        if (dir.reaction_set.entries.len > 0) {
                            i += 1;
                            continue;
                        }
                    }

                    w.dir_table.swapRemoveAt(i);
                    w.os.handle_table.swapRemoveAt(i);
                    dir.deinit(gpa, w);
                }
                w.generation +%= 1;
            }
            w.dir_count = w.dir_table.count();
        }

        fn wait(w: *Watch, gpa: Allocator, io: Io, timeout: Timeout) !WaitResult {
            for (0..2) |attempt| {
                while (w.os.ready_dirs.popFirst()) |ready_node| {
                    const dir: *Directory = @fieldParentPtr("ready_node", ready_node);
                    assert(dir.state == .ready);
                    dir.state = .idle;
                    switch (dir.iosb.u.Status) {
                        .SUCCESS => return if (try markDirtySteps(w, gpa, dir)) .dirty else .clean,
                        .PENDING => unreachable,
                        .CANCELLED => {},
                        else => |status| return windows.unexpectedStatus(status),
                    }
                    try dir.startListening(w);
                }
                try io.checkCancel();
                if (attempt == 1) return .timeout;
                const delay_interval: windows.LARGE_INTEGER = switch (timeout) {
                    .none => std.math.minInt(windows.LARGE_INTEGER),
                    .ms => |ms| -@as(windows.LARGE_INTEGER, ms) * (std.time.ns_per_ms / 100),
                };
                _ = windows.ntdll.NtDelayExecution(.TRUE, &delay_interval);
            } else unreachable;
        }
    },
    .dragonfly, .freebsd, .netbsd, .openbsd, .ios, .tvos, .visionos, .watchos => struct {
        const posix = std.posix;

        kq_fd: i32,
        /// Indexes correspond 1:1 with `dir_table`.
        handles: std.MultiArrayList(struct {
            rs: ReactionSet,
            /// If the corresponding dir_table Path has sub_path == "", then it
            /// suffices as the open directory handle, and this value will be
            /// -1. Otherwise, it needs to be opened in update(), and will be
            /// stored here.
            dir_fd: i32,
        }),

        const dir_open_flags: posix.O = f: {
            var f: posix.O = .{
                .ACCMODE = .RDONLY,
                .NOFOLLOW = false,
                .DIRECTORY = true,
                .CLOEXEC = true,
            };
            if (@hasField(posix.O, "EVTONLY")) f.EVTONLY = true;
            if (@hasField(posix.O, "PATH")) f.PATH = true;
            break :f f;
        };

        const EV = std.c.EV;
        const NOTE = std.c.NOTE;

        fn init(cwd_path: []const u8) !Watch {
            _ = cwd_path;
            return .{
                .dir_table = .{},
                .dir_count = 0,
                .os = .{
                    .kq_fd = try Io.Kqueue.createFileDescriptor(),
                    .handles = .empty,
                },
                .generation = 0,
            };
        }

        fn update(w: *Watch, gpa: Allocator, steps: []const *Step) !void {
            const handles = &w.os.handles;
            for (steps) |step| {
                for (step.inputs.table.keys(), step.inputs.table.values()) |path, *files| {
                    const reaction_set = rs: {
                        const gop = try w.dir_table.getOrPut(gpa, path);
                        if (!gop.found_existing) {
                            const skip_open_dir = path.sub_path.len == 0;
                            const dir_fd = if (skip_open_dir)
                                path.root_dir.handle.handle
                            else
                                posix.openat(path.root_dir.handle.handle, path.sub_path, dir_open_flags, 0) catch |err| {
                                    fatal("failed to open directory {f}: {t}", .{ path, err });
                                };
                            // Empirically the dir has to stay open or else no events are triggered.
                            errdefer if (!skip_open_dir) std.Io.Threaded.closeFd(dir_fd);
                            const changes = [1]posix.Kevent{.{
                                .ident = @bitCast(@as(isize, dir_fd)),
                                .filter = std.c.EVFILT.VNODE,
                                .flags = EV.ADD | EV.ENABLE | EV.CLEAR,
                                .fflags = NOTE.DELETE | NOTE.WRITE | NOTE.RENAME | NOTE.REVOKE,
                                .data = 0,
                                .udata = gop.index,
                            }};
                            _ = try Io.Kqueue.kevent(w.os.kq_fd, &changes, &.{}, null);
                            assert(handles.len == gop.index);
                            try handles.append(gpa, .{
                                .rs = .{},
                                .dir_fd = if (skip_open_dir) -1 else dir_fd,
                            });
                        }

                        break :rs &handles.items(.rs)[gop.index];
                    };
                    for (files.items) |basename| {
                        const gop = try reaction_set.getOrPut(gpa, basename);
                        if (!gop.found_existing) gop.value_ptr.* = .{};
                        try gop.value_ptr.put(gpa, step, w.generation);
                    }
                }
            }

            {
                // Remove marks for files that are no longer inputs.
                var i: usize = 0;
                while (i < handles.len) {
                    {
                        const reaction_set = &handles.items(.rs)[i];
                        var step_set_i: usize = 0;
                        while (step_set_i < reaction_set.entries.len) {
                            const step_set = &reaction_set.values()[step_set_i];
                            var dirent_i: usize = 0;
                            while (dirent_i < step_set.entries.len) {
                                const generations = step_set.values();
                                if (generations[dirent_i] == w.generation) {
                                    dirent_i += 1;
                                    continue;
                                }
                                step_set.swapRemoveAt(dirent_i);
                            }
                            if (step_set.entries.len > 0) {
                                step_set_i += 1;
                                continue;
                            }
                            reaction_set.swapRemoveAt(step_set_i);
                        }
                        if (reaction_set.entries.len > 0) {
                            i += 1;
                            continue;
                        }
                    }

                    // If the sub_path == "" then this patch has already the
                    // dir fd that we need to use as the ident to remove the
                    // event. If it was opened above with openat() then we need
                    // to access that data via the dir_fd field.
                    const path = w.dir_table.keys()[i];
                    const dir_fd = if (path.sub_path.len == 0)
                        path.root_dir.handle.handle
                    else
                        handles.items(.dir_fd)[i];
                    assert(dir_fd != -1);

                    // The changelist also needs to update the udata field of the last
                    // event, since we are doing a swap remove, and we store the dir_table
                    // index in the udata field.
                    const last_dir_fd = fd: {
                        const last_path = w.dir_table.keys()[handles.len - 1];
                        const last_dir_fd = if (last_path.sub_path.len == 0)
                            last_path.root_dir.handle.handle
                        else
                            handles.items(.dir_fd)[handles.len - 1];
                        assert(last_dir_fd != -1);
                        break :fd last_dir_fd;
                    };
                    const changes = [_]posix.Kevent{
                        .{
                            .ident = @bitCast(@as(isize, dir_fd)),
                            .filter = std.c.EVFILT.VNODE,
                            .flags = EV.DELETE,
                            .fflags = 0,
                            .data = 0,
                            .udata = i,
                        },
                        .{
                            .ident = @bitCast(@as(isize, last_dir_fd)),
                            .filter = std.c.EVFILT.VNODE,
                            .flags = EV.ADD,
                            .fflags = NOTE.DELETE | NOTE.WRITE | NOTE.RENAME | NOTE.REVOKE,
                            .data = 0,
                            .udata = i,
                        },
                    };
                    const filtered_changes = if (i == handles.len - 1) changes[0..1] else &changes;
                    _ = try Io.Kqueue.kevent(w.os.kq_fd, filtered_changes, &.{}, null);
                    if (path.sub_path.len != 0) std.Io.Threaded.closeFd(dir_fd);

                    w.dir_table.swapRemoveAt(i);
                    handles.swapRemove(i);
                }
                w.generation +%= 1;
            }
            w.dir_count = w.dir_table.count();
        }

        fn wait(w: *Watch, gpa: Allocator, io: Io, timeout: Timeout) !WaitResult {
            _ = io;
            var timespec_buffer: posix.timespec = undefined;
            var event_buffer: [100]posix.Kevent = undefined;
            var n = try Io.Kqueue.kevent(w.os.kq_fd, &.{}, &event_buffer, timeout.toTimespec(&timespec_buffer));
            if (n == 0) return .timeout;
            const reaction_sets = w.os.handles.items(.rs);
            var any_dirty = markDirtySteps(gpa, reaction_sets, event_buffer[0..n], false);
            timespec_buffer = .{ .sec = 0, .nsec = 0 };
            while (n == event_buffer.len) {
                n = try Io.Kqueue.kevent(w.os.kq_fd, &.{}, &event_buffer, &timespec_buffer);
                if (n == 0) break;
                any_dirty = markDirtySteps(gpa, reaction_sets, event_buffer[0..n], any_dirty);
            }
            return if (any_dirty) .dirty else .clean;
        }

        fn markDirtySteps(
            gpa: Allocator,
            reaction_sets: []ReactionSet,
            events: []const std.c.Kevent,
            start_any_dirty: bool,
        ) bool {
            var any_dirty = start_any_dirty;
            for (events) |event| {
                const index: usize = @intCast(event.udata);
                const reaction_set = &reaction_sets[index];
                // If we knew the basename of the changed file, here we would
                // mark only the step set dirty, and possibly the glob set:
                //if (reaction_set.getPtr(".")) |glob_set|
                //    any_dirty = markStepSetDirty(gpa, glob_set, any_dirty);
                //if (reaction_set.getPtr(file_name)) |step_set|
                //    any_dirty = markStepSetDirty(gpa, step_set, any_dirty);
                // However we don't know the file name so just mark all the
                // sets dirty for this directory.
                for (reaction_set.values()) |*step_set| {
                    any_dirty = markStepSetDirty(gpa, step_set, any_dirty);
                }
            }
            return any_dirty;
        }
    },
    .macos => struct {
        fse: FsEvents,

        fn init(cwd_path: []const u8) !Watch {
            return .{
                .os = .{ .fse = try .init(cwd_path) },
                .dir_count = 0,
                .dir_table = undefined,
                .generation = undefined,
            };
        }
        fn update(w: *Watch, gpa: Allocator, steps: []const *Step) !void {
            try w.os.fse.setPaths(gpa, steps);
            w.dir_count = w.os.fse.watch_roots.len;
        }
        fn wait(w: *Watch, gpa: Allocator, io: Io, timeout: Timeout) !WaitResult {
            _ = io;
            return w.os.fse.wait(gpa, switch (timeout) {
                .none => null,
                .ms => |ms| @as(u64, ms) * std.time.ns_per_ms,
            });
        }
    },
    else => void,
};

pub fn init(cwd_path: []const u8) !Watch {
    return Os.init(cwd_path);
}

pub const Match = struct {
    /// Relative to the watched directory, the file path that triggers this
    /// match.
    basename: []const u8,
    /// The step to re-run when file corresponding to `basename` is changed.
    step: *Step,

    pub const Context = struct {
        pub fn hash(self: Context, a: Match) u32 {
            _ = self;
            var hasher = Hash.init(0);
            std.hash.autoHash(&hasher, a.step);
            hasher.update(a.basename);
            return @truncate(hasher.final());
        }
        pub fn eql(self: Context, a: Match, b: Match, b_index: usize) bool {
            _ = self;
            _ = b_index;
            return a.step == b.step and std.mem.eql(u8, a.basename, b.basename);
        }
    };
};

fn markAllFilesDirty(w: *Watch, gpa: Allocator) void {
    for (switch (builtin.os.tag) {
        .windows => w.os.handle_table.keys(),
        else => w.os.handle_table.values(),
    }) |item| {
        const reaction_set = switch (builtin.os.tag) {
            .linux, .windows => item.reaction_set,
            else => item,
        };
        for (reaction_set.values()) |step_set| {
            for (step_set.keys()) |step| {
                _ = step.invalidateResult(gpa);
            }
        }
    }
}

fn markStepSetDirty(gpa: Allocator, step_set: *StepSet, any_dirty: bool) bool {
    var this_any_dirty = false;
    for (step_set.keys()) |step| {
        if (step.invalidateResult(gpa)) this_any_dirty = true;
    }
    return any_dirty or this_any_dirty;
}

pub fn update(w: *Watch, gpa: Allocator, steps: []const *Step) !void {
    return Os.update(w, gpa, steps);
}

pub const Timeout = union(enum) {
    none,
    ms: u16,

    pub fn to_i32_ms(t: Timeout) i32 {
        return switch (t) {
            .none => -1,
            .ms => |ms| ms,
        };
    }

    pub fn toTimespec(t: Timeout, buf: *std.posix.timespec) ?*std.posix.timespec {
        return switch (t) {
            .none => null,
            .ms => |ms_u16| {
                const ms: isize = ms_u16;
                buf.* = .{
                    .sec = @divTrunc(ms, std.time.ms_per_s),
                    .nsec = @rem(ms, std.time.ms_per_s) * std.time.ns_per_ms,
                };
                return buf;
            },
        };
    }
};

pub const WaitResult = enum {
    timeout,
    /// File system watching triggered on files that were marked as inputs to at least one Step.
    /// Relevant steps have been marked dirty.
    dirty,
    /// File system watching triggered but none of the events were relevant to
    /// what we are listening to. There is nothing to do.
    clean,
};

pub fn wait(w: *Watch, gpa: Allocator, io: Io, timeout: Timeout) !WaitResult {
    return Os.wait(w, gpa, io, timeout);
}

test "Build.Watch Linux watches metadata changes" {
    if (!@hasDecl(Watch, "linux_fan_mask")) {
        return error.WatchLinuxAttributeMaskUnavailable;
    }
    try std.testing.expect(@field(Watch, "linux_fan_mask").ATTRIB);
}

test "Build.Watch Windows watches attribute changes" {
    if (!@hasDecl(Watch, "windows_notify_filter")) {
        return error.WatchWindowsAttributeFilterUnavailable;
    }
    try std.testing.expect(@field(Watch, "windows_notify_filter").ATTRIBUTES);
}

test "Build.Watch kqueue watches vnode attribute changes" {
    inline for (.{
        "kqueue_vnode_fflags",
        "kqueue_child_file_fflags",
        "kqueue_note_extend",
        "kqueueNeedsChildWatch",
        "kqueueGlobNeedsChildScan",
    }) |declaration_name| {
        if (!@hasDecl(Watch, declaration_name)) {
            return error.WatchKqueueAttributeFilterUnavailable;
        }
    }
    const note_extend = 0x0000_0004;
    const note_attrib = 0x0000_0008;
    try std.testing.expectEqual(note_extend, @field(Watch, "kqueue_note_extend"));
    try std.testing.expect(@field(Watch, "kqueue_vnode_fflags") & note_extend != 0);
    try std.testing.expect(@field(Watch, "kqueue_child_file_fflags") & note_extend != 0);
    try std.testing.expect(@field(Watch, "kqueue_vnode_fflags") & note_attrib != 0);
    try std.testing.expect(@field(Watch, "kqueue_child_file_fflags") & note_attrib != 0);
    try std.testing.expect(!@field(Watch, "kqueueNeedsChildWatch")("."));
    try std.testing.expect(@field(Watch, "kqueueNeedsChildWatch")("named.zig"));
    try std.testing.expect(@field(Watch, "kqueueGlobNeedsChildScan")("."));
    try std.testing.expect(!@field(Watch, "kqueueGlobNeedsChildScan")("named.zig"));
}

test "Build.Watch macOS requests unfiltered file events" {
    if (!@hasDecl(FsEvents, "stream_create_flags")) {
        return error.WatchFsEventsFileEventFilterUnavailable;
    }
    try std.testing.expect(@field(FsEvents, "stream_create_flags").file_events);
}

test "Build.Watch finds DFID_NAME after unordered fanotify records" {
    if (!@hasDecl(Watch, "findDfidNameRecord")) {
        return error.WatchFanotifyRecordWalkUnavailable;
    }

    const fanotify = std.os.linux.fanotify;
    const Header = fanotify.event_info_header;
    const Fid = fanotify.event_info_fid;
    const first_record_len = @sizeOf(Header);
    const handle_bytes = 2;
    const file_name_z = "watched.zig\x00";
    const second_record_len = @offsetOf(Fid, "handle") +
        @sizeOf(std.os.linux.file_handle) + handle_bytes + file_name_z.len;
    var records: [first_record_len + second_record_len]u8 = @splat(0);

    const first_header: *align(1) Header = @ptrCast(&records);
    first_header.* = .{
        .info_type = .FID,
        .pad = 0,
        .len = first_record_len,
    };

    const second_header: *align(1) Header = @ptrCast(&records[first_record_len]);
    second_header.* = .{
        .info_type = .DFID_NAME,
        .pad = 0,
        .len = second_record_len,
    };
    const handle_offset = first_record_len + @offsetOf(Fid, "handle");
    const file_handle: *align(1) std.os.linux.file_handle = @ptrCast(&records[handle_offset]);
    file_handle.* = .{
        .handle_bytes = handle_bytes,
        .handle_type = 1,
        .f_handle = .{},
    };
    const handle_data: [*]u8 = &file_handle.f_handle;
    const expected_handle_data: [handle_bytes]u8 = .{ 0xa5, 0x5a };
    @memcpy(handle_data[0..handle_bytes], &expected_handle_data);
    const file_name_offset = handle_offset + @sizeOf(std.os.linux.file_handle) + handle_bytes;
    @memcpy(records[file_name_offset..][0..file_name_z.len], file_name_z);

    const record = @field(Watch, "findDfidNameRecord")(&records) orelse
        return error.WatchFanotifyDfidNameRecordNotFound;
    try std.testing.expectEqualStrings("watched.zig", record.file_name);
    try std.testing.expectEqual(@as(u32, handle_bytes), record.file_handle.handle_bytes);
}

test "Build.Watch stops a fanotify batch after one fail-closed event" {
    if (!@hasDecl(Watch, "FanotifyBatchIterator")) {
        return error.WatchFanotifyBatchTerminationUnavailable;
    }

    const Metadata = std.os.linux.fanotify.event_metadata;
    const event_len = @sizeOf(Metadata);
    var events: [event_len * 2]u8 = @splat(0);
    inline for (.{ 0, event_len }) |offset| {
        const metadata: *align(1) Metadata = @ptrCast(&events[offset]);
        metadata.* = .{
            .event_len = event_len,
            .vers = Metadata.VERSION,
            .reserved = 0,
            .metadata_len = event_len,
            .mask = .{},
            .fd = -1,
            .pid = 0,
        };
    }

    const Iterator = @field(Watch, "FanotifyBatchIterator");
    var iterator = Iterator.init(&events);
    const first = iterator.next() orelse return error.WatchFanotifyFallbackMissing;
    switch (first) {
        .fallback => {},
        .named => return error.WatchFanotifyFallbackMisclassified,
    }
    try std.testing.expect(iterator.next() == null);
}

test "Build.Watch setup publication is transactional" {
    inline for (.{
        "linuxGetOrCreateFanotifyFd",
        "windowsGetOrCreateDirectory",
    }) |declaration_name| {
        if (!@hasDecl(Watch, declaration_name)) {
            return error.WatchSetupPublicationTransactionUnavailable;
        }
    }
}

test {
    _ = FsEvents;
}

const WatchTestStep = struct {
    step: Step,

    fn init(gpa: Allocator, watch_path: Cache.Path, basename: []const u8) !WatchTestStep {
        var files: Step.Inputs.Files = .empty;
        errdefer files.deinit(gpa);
        try files.append(gpa, basename);

        var step: Step = undefined;
        step.dependants = .empty;
        step.inputs = .init;
        errdefer step.inputs.table.deinit(gpa);
        try step.inputs.table.put(gpa, watch_path, files);
        step.state = .success;
        step.pending_deps = 0;
        step.result_error_msgs = .empty;
        step.result_error_bundle = .empty;
        step.result_stderr = "";
        step.result_cached = false;
        step.result_duration_ns = null;
        step.result_peak_rss = 0;
        step.result_failed_command = null;
        step.test_results = .{};
        return .{ .step = step };
    }

    fn deinit(test_step: *WatchTestStep, gpa: Allocator) void {
        test_step.step.inputs.clear(gpa);
        test_step.step.inputs.table.deinit(gpa);
    }
};

test "Build.Watch replays a permission change after update and before wait" {
    if (!std.meta.hasFn(Watch, "deinit")) {
        return error.WatchTeardownUnavailable;
    }
    if (!have_impl) return error.SkipZigTest;

    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file_name = "watched-permissions.txt";
    var file = try tmp.dir.createFile(io, file_name, .{ .read = true });
    const original_permissions = (try file.stat(io)).permissions;
    defer {
        file.setPermissions(io, original_permissions) catch {};
        file.close(io);
    }

    const cwd_path = try std.process.currentPathAlloc(io, gpa);
    defer gpa.free(cwd_path);
    const tmp_path = try std.fs.path.join(gpa, &.{
        ".zig-cache",
        "tmp",
        &tmp.sub_path,
    });
    defer gpa.free(tmp_path);
    const watch_path: Cache.Path = .{
        .root_dir = .{
            .path = tmp_path,
            .handle = tmp.dir,
        },
    };
    var test_step = try WatchTestStep.init(gpa, watch_path, file_name);
    defer test_step.deinit(gpa);

    var watch = try Watch.init(cwd_path);
    defer @field(Watch, "deinit")(&watch, gpa);
    try watch.update(gpa, &.{&test_step.step});
    try file.setPermissions(io, original_permissions.setReadOnly(true));

    try std.testing.expectEqual(WaitResult.dirty, try watch.wait(gpa, io, .{ .ms = 5_000 }));
    try std.testing.expectEqual(Step.State.precheck_done, test_step.step.state);
}

test "Build.Watch kqueue accumulates identity repair for coalesced events" {
    inline for (.{
        "KqueueDirectoryEventState",
        "kqueue_note_delete",
        "kqueue_note_write",
        "kqueue_note_extend",
        "kqueue_note_attrib",
        "kqueue_note_rename",
        "kqueue_note_revoke",
    }) |declaration_name| {
        if (!@hasDecl(Watch, declaration_name)) {
            return error.WatchKqueueDirectoryRebindPlanUnavailable;
        }
    }

    const EventState = @field(Watch, "KqueueDirectoryEventState");
    if (!std.meta.hasFn(EventState, "observe") or !std.meta.hasFn(EventState, "take")) {
        return error.WatchKqueueDirectoryRebindPlanUnavailable;
    }
    if (!std.meta.hasFn(EventState, "hasPendingRepair")) {
        return error.WatchKqueuePendingRepairGateUnavailable;
    }
    const note_delete = @field(Watch, "kqueue_note_delete");
    const note_write = @field(Watch, "kqueue_note_write");
    const note_extend = @field(Watch, "kqueue_note_extend");
    const note_attrib = @field(Watch, "kqueue_note_attrib");
    const note_rename = @field(Watch, "kqueue_note_rename");
    const note_revoke = @field(Watch, "kqueue_note_revoke");

    var event_state: EventState = .{};
    try std.testing.expect(!event_state.hasPendingRepair());
    event_state.observe(note_write);
    try std.testing.expect(event_state.hasPendingRepair());
    const entry_change = event_state.take();
    const expected_entry_change: @TypeOf(entry_change) = .{
        .scan_glob = true,
        .rebind_children = true,
        .rebind_directory = false,
    };
    try std.testing.expectEqualDeep(expected_entry_change, entry_change);
    try std.testing.expect(!event_state.hasPendingRepair());

    event_state.observe(note_extend);
    try std.testing.expectEqualDeep(expected_entry_change, event_state.take());

    event_state.observe(note_write | note_rename);
    const coalesced_change = event_state.take();
    const expected_coalesced_change: @TypeOf(coalesced_change) = .{
        .scan_glob = true,
        .rebind_children = true,
        .rebind_directory = true,
    };
    try std.testing.expectEqualDeep(expected_coalesced_change, coalesced_change);

    inline for (.{ note_delete, note_revoke }) |destructive_flag| {
        event_state.observe(destructive_flag | note_attrib);
        const destructive_change = event_state.take();
        const expected_destructive_change: @TypeOf(destructive_change) = .{
            .scan_glob = true,
            .rebind_children = true,
            .rebind_directory = true,
        };
        try std.testing.expectEqualDeep(expected_destructive_change, destructive_change);
    }

    event_state.observe(note_attrib);
    try std.testing.expect(!event_state.hasPendingRepair());
    const metadata_change = event_state.take();
    const expected_metadata_change: @TypeOf(metadata_change) = .{
        .scan_glob = false,
        .rebind_children = false,
        .rebind_directory = false,
    };
    try std.testing.expectEqualDeep(expected_metadata_change, metadata_change);
    try std.testing.expectEqualDeep(expected_metadata_change, event_state.take());
}

test "Build.Watch kqueue skips absent children without pending namespace work" {
    if (builtin.os.tag != .dragonfly and
        builtin.os.tag != .freebsd and
        builtin.os.tag != .netbsd and
        builtin.os.tag != .openbsd and
        builtin.os.tag != .ios and
        builtin.os.tag != .tvos and
        builtin.os.tag != .visionos and
        builtin.os.tag != .watchos)
    {
        return error.SkipZigTest;
    }
    if (comptime !std.meta.hasFn(Watch, "repair") or !std.meta.hasFn(Watch, "deinit")) {
        return error.WatchKqueuePendingRepairUnavailable;
    }

    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const original_permissions = (try tmp.dir.stat(io)).permissions;
    defer tmp.dir.setPermissions(io, original_permissions) catch {};

    const watch_path: Cache.Path = .{
        .root_dir = .{
            .path = "",
            .handle = tmp.dir,
        },
    };
    var test_step = try WatchTestStep.init(gpa, watch_path, "missing.zig");
    defer test_step.deinit(gpa);

    var watch = try Watch.init("");
    defer watch.deinit(gpa);
    try watch.update(gpa, io, &.{&test_step.step});

    try tmp.dir.setPermissions(io, .fromMode(0));
    try watch.repair(gpa, io, &.{&test_step.step});
}

test "Build.Watch kqueue marks each directory glob once per event batch" {
    if (!@hasDecl(Watch, "kqueueShouldMarkGlob")) {
        return error.WatchKqueueGlobBatchDeduplicationUnavailable;
    }
    const shouldMarkGlob = @field(Watch, "kqueueShouldMarkGlob");
    var last_marked_batch: u64 = 0;

    try std.testing.expect(shouldMarkGlob(&last_marked_batch, 1));
    try std.testing.expect(!shouldMarkGlob(&last_marked_batch, 1));
    try std.testing.expect(shouldMarkGlob(&last_marked_batch, 2));
}

test "Build.Watch kqueue closes owned event descriptors without EV_DELETE" {
    if (!@hasDecl(Watch, "kqueueReleaseEvent")) {
        return error.WatchKqueueOwnedEventReleaseUnavailable;
    }

    const ReleaseProbe = struct {
        closed_fd: ?i32 = null,
        deleted_fd: ?i32 = null,
        deleted_event_id: ?usize = null,

        fn closeEventFd(probe: *@This(), fd: i32) void {
            probe.closed_fd = fd;
        }

        fn deleteEventFilter(probe: *@This(), fd: i32, event_id: usize) void {
            probe.deleted_fd = fd;
            probe.deleted_event_id = event_id;
        }
    };

    var owned_probe: ReleaseProbe = .{};
    @field(Watch, "kqueueReleaseEvent")(&owned_probe, true, 17, 23);
    try std.testing.expectEqual(@as(?i32, 17), owned_probe.closed_fd);
    try std.testing.expectEqual(@as(?i32, null), owned_probe.deleted_fd);
    try std.testing.expectEqual(@as(?usize, null), owned_probe.deleted_event_id);

    var borrowed_probe: ReleaseProbe = .{};
    @field(Watch, "kqueueReleaseEvent")(&borrowed_probe, false, 29, 31);
    try std.testing.expectEqual(@as(?i32, null), borrowed_probe.closed_fd);
    try std.testing.expectEqual(@as(?i32, 29), borrowed_probe.deleted_fd);
    try std.testing.expectEqual(@as(?usize, 31), borrowed_probe.deleted_event_id);
}

fn linuxOpenFdCount(io: Io) !usize {
    var fd_directory = try Io.Dir.openDirAbsolute(io, "/proc/self/fd", .{ .iterate = true });
    defer fd_directory.close(io);
    var iterator = fd_directory.iterateAssumeFirstIteration();
    var count: usize = 0;
    while (try iterator.next(io)) |_| count += 1;
    return count;
}

test "Build.Watch Linux rolls back and retries every setup allocation failure" {
    if (!std.meta.hasFn(Watch, "deinit")) {
        return error.WatchTeardownUnavailable;
    }
    if (builtin.os.tag != .linux) return error.SkipZigTest;

    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var file = try tmp.dir.createFile(io, "watched.txt", .{});
    file.close(io);

    const tmp_path = try std.fs.path.join(gpa, &.{
        ".zig-cache",
        "tmp",
        &tmp.sub_path,
    });
    defer gpa.free(tmp_path);
    const watch_path: Cache.Path = .{
        .root_dir = .{
            .path = tmp_path,
            .handle = tmp.dir,
        },
    };
    var test_step = try WatchTestStep.init(gpa, watch_path, "watched.txt");
    defer test_step.deinit(gpa);
    const baseline_fd_count = linuxOpenFdCount(io) catch return error.SkipZigTest;

    {
        var preflight_watch = try Watch.init("");
        defer @field(Watch, "deinit")(&preflight_watch, gpa);
        preflight_watch.update(gpa, &.{&test_step.step}) catch return error.SkipZigTest;
    }
    try std.testing.expectEqual(baseline_fd_count, try linuxOpenFdCount(io));

    const allocation_count = allocation_count: {
        var counting_allocator_state = std.testing.FailingAllocator.init(gpa, .{});
        const counting_allocator = counting_allocator_state.allocator();
        var watch = try Watch.init("");
        try watch.update(counting_allocator, &.{&test_step.step});
        @field(Watch, "deinit")(&watch, counting_allocator);
        try std.testing.expectEqual(
            counting_allocator_state.allocated_bytes,
            counting_allocator_state.freed_bytes,
        );
        try std.testing.expectEqual(baseline_fd_count, try linuxOpenFdCount(io));
        break :allocation_count counting_allocator_state.alloc_index;
    };
    try std.testing.expect(allocation_count > 0);

    for (0..allocation_count) |fail_index| {
        var failing_allocator_state = std.testing.FailingAllocator.init(gpa, .{
            .fail_index = fail_index,
        });
        const failing_allocator = failing_allocator_state.allocator();
        var watch = try Watch.init("");
        var watch_live = true;
        defer if (watch_live) @field(Watch, "deinit")(&watch, failing_allocator);

        try std.testing.expectError(
            error.OutOfMemory,
            watch.update(failing_allocator, &.{&test_step.step}),
        );
        try std.testing.expect(failing_allocator_state.has_induced_failure);
        try std.testing.expectEqual(baseline_fd_count, try linuxOpenFdCount(io));

        failing_allocator_state.fail_index = std.math.maxInt(usize);
        try watch.update(failing_allocator, &.{&test_step.step});
        @field(Watch, "deinit")(&watch, failing_allocator);
        watch_live = false;

        try std.testing.expectEqual(
            failing_allocator_state.allocated_bytes,
            failing_allocator_state.freed_bytes,
        );
        try std.testing.expectEqual(baseline_fd_count, try linuxOpenFdCount(io));
    }
}

test "Build.Watch Linux self events invalidate every directory reaction" {
    if (comptime @hasDecl(Watch, "linuxApplyNamedEvent")) {
        const gpa = std.testing.allocator;
        const watch_path: Cache.Path = .{
            .root_dir = .{
                .path = "",
                .handle = Io.Dir.cwd(),
            },
        };
        var glob_step = try WatchTestStep.init(gpa, watch_path, ".");
        defer glob_step.deinit(gpa);
        var named_step = try WatchTestStep.init(gpa, watch_path, "named.zig");
        defer named_step.deinit(gpa);
        var unrelated_step = try WatchTestStep.init(gpa, watch_path, "unrelated.zig");
        defer unrelated_step.deinit(gpa);

        var reaction_set: ReactionSet = .empty;
        defer {
            for (reaction_set.values()) |*step_set| step_set.deinit(gpa);
            reaction_set.deinit(gpa);
        }
        inline for (.{
            .{ ".", &glob_step.step },
            .{ "named.zig", &named_step.step },
            .{ "unrelated.zig", &unrelated_step.step },
        }) |entry| {
            const gop = try reaction_set.getOrPut(gpa, entry[0]);
            if (!gop.found_existing) gop.value_ptr.* = .empty;
            try gop.value_ptr.put(gpa, entry[1], 0);
        }

        const Mask = @FieldType(std.os.linux.fanotify.event_metadata, "mask");
        var self_mask: Mask = .{};
        self_mask.DELETE_SELF = true;
        var identity_repair_needed = false;
        try std.testing.expect(@field(Watch, "linuxApplyNamedEvent")(
            gpa,
            &reaction_set,
            &identity_repair_needed,
            self_mask,
            ".",
            false,
        ));
        try std.testing.expect(identity_repair_needed);
        try std.testing.expectEqual(Step.State.precheck_done, glob_step.step.state);
        try std.testing.expectEqual(Step.State.precheck_done, named_step.step.state);
        try std.testing.expectEqual(Step.State.precheck_done, unrelated_step.step.state);

        glob_step.step.state = .success;
        named_step.step.state = .success;
        unrelated_step.step.state = .success;
        var metadata_mask: Mask = .{};
        metadata_mask.ATTRIB = true;
        identity_repair_needed = false;
        try std.testing.expect(@field(Watch, "linuxApplyNamedEvent")(
            gpa,
            &reaction_set,
            &identity_repair_needed,
            metadata_mask,
            "named.zig",
            false,
        ));
        try std.testing.expect(!identity_repair_needed);
        try std.testing.expectEqual(Step.State.precheck_done, glob_step.step.state);
        try std.testing.expectEqual(Step.State.precheck_done, named_step.step.state);
        try std.testing.expectEqual(Step.State.success, unrelated_step.step.state);
    } else {
        return error.WatchLinuxSelfEventInvalidationUnavailable;
    }
}

test "Build.Watch Linux replacement repair invalidates the complete watcher" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (comptime !std.meta.hasFn(Watch, "repair")) {
        return error.WatchLinuxReplacementHandoffUnavailable;
    }

    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var first_tmp = std.testing.tmpDir(.{});
    defer first_tmp.cleanup();
    var second_tmp = std.testing.tmpDir(.{});
    defer second_tmp.cleanup();
    var first_file = try first_tmp.dir.createFile(io, "first.zig", .{});
    first_file.close(io);
    var second_file = try second_tmp.dir.createFile(io, "second.zig", .{});
    second_file.close(io);

    const first_watch_path: Cache.Path = .{
        .root_dir = .{
            .path = "",
            .handle = first_tmp.dir,
        },
    };
    const second_watch_path: Cache.Path = .{
        .root_dir = .{
            .path = "",
            .handle = second_tmp.dir,
        },
    };
    var first_step = try WatchTestStep.init(gpa, first_watch_path, "first.zig");
    defer first_step.deinit(gpa);
    var second_step = try WatchTestStep.init(gpa, second_watch_path, "second.zig");
    defer second_step.deinit(gpa);
    const steps = [_]*Step{ &first_step.step, &second_step.step };

    var watch = try Watch.init("");
    defer @field(Watch, "deinit")(&watch, gpa);
    watch.update(gpa, io, &steps) catch |err| switch (err) {
        error.PermissionDenied => return error.SkipZigTest,
        else => return err,
    };
    try std.testing.expect(watch.os.handle_table.count() > 0);
    watch.os.handle_table.values()[0].identity_repair_needed = true;

    try @field(Watch, "repair")(&watch, gpa, io, &steps);
    try std.testing.expectEqual(Step.State.precheck_done, first_step.step.state);
    try std.testing.expectEqual(Step.State.precheck_done, second_step.step.state);
}
