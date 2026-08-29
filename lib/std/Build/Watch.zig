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
    const mask = @field(Watch, "linux_fan_mask");
    try std.testing.expect(mask.ATTRIB);
    try std.testing.expect(mask.DELETE_SELF);
    try std.testing.expect(mask.MOVE_SELF);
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

    const fanotify = std.os.linux.fanotify;
    const Metadata = fanotify.event_metadata;
    const Fid = fanotify.event_info_fid;
    const handle_bytes = 2;
    const fid_record_len = @offsetOf(Fid, "handle") +
        @sizeOf(std.os.linux.file_handle) + handle_bytes;
    const first_event_len = @sizeOf(Metadata) + fid_record_len;
    const second_event_len = @sizeOf(Metadata);
    var events: [first_event_len + second_event_len]u8 = @splat(0);

    const first_metadata: *align(1) Metadata = @ptrCast(&events[0]);
    first_metadata.* = .{
        .event_len = first_event_len,
        .vers = Metadata.VERSION,
        .reserved = 0,
        .metadata_len = @sizeOf(Metadata),
        .mask = .{ .MOVE_SELF = true },
        .fd = -1,
        .pid = 0,
    };
    const fid: *align(1) Fid = @ptrCast(&events[@sizeOf(Metadata)]);
    fid.hdr = .{
        .info_type = .FID,
        .pad = 0,
        .len = fid_record_len,
    };
    fid.fsid = @splat(0);
    const file_handle: *align(1) std.os.linux.file_handle = @ptrCast(&fid.handle);
    file_handle.* = .{
        .handle_bytes = handle_bytes,
        .handle_type = 1,
        .f_handle = .{},
    };

    const second_metadata: *align(1) Metadata = @ptrCast(&events[first_event_len]);
    second_metadata.* = .{
        .event_len = second_event_len,
        .vers = Metadata.VERSION,
        .reserved = 0,
        .metadata_len = @sizeOf(Metadata),
        .mask = .{ .Q_OVERFLOW = true },
        .fd = -1,
        .pid = 0,
    };

    const Iterator = @field(Watch, "FanotifyBatchIterator");
    var iterator = Iterator.init(&events);
    const first = iterator.next() orelse return error.WatchFanotifyFallbackMissing;
    switch (first) {
        .fallback => |reason| try std.testing.expectEqual(Iterator.Fallback.missing_name, reason),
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

const WatchGraphTestBackend = struct {
    const Root = u3;
    const Reaction = u16;
    const ComparisonCounters = struct {
        basename_hashes: usize = 0,
        basename_eqls: usize = 0,
        basename_probes: usize = 0,
        identity_hashes: usize = 0,
        identity_eqls: usize = 0,
        identity_probes: usize = 0,
    };
    const Identity = struct {
        value: u32,
        observation: usize,
        counters: *ComparisonCounters,
    };
    const IdentityContext = struct {
        pub fn hash(_: IdentityContext, identity: Identity) u32 {
            identity.counters.identity_hashes += 1;
            return @truncate(Hash.hash(0, std.mem.asBytes(&identity.value)));
        }

        pub fn eql(_: IdentityContext, a: Identity, b: Identity, _: usize) bool {
            a.counters.identity_eqls += 1;
            return a.value == b.value;
        }
    };
    const BasenameContext = struct {
        counters: *ComparisonCounters,

        pub fn hash(context: BasenameContext, basename: []const u8) u32 {
            context.counters.basename_hashes += 1;
            return @truncate(Hash.hash(0, basename));
        }

        pub fn eql(
            context: BasenameContext,
            a: []const u8,
            b: []const u8,
            _: usize,
        ) bool {
            context.counters.basename_eqls += 1;
            return std.mem.eql(u8, a, b);
        }
    };
    const Candidate = struct {
        identity: Identity,
        token: usize,
    };
    const Resource = struct {
        identity: Identity,
        token: usize,
    };
    const Lifecycle = enum {
        unused,
        candidate,
        published,
        discarded,
        closed,
    };

    const Edge = struct {
        parent_identity: u32,
        basename: []const u8,
        child_identity: ?u32,
    };

    roots: [8]?u32 = @splat(null),
    edges: std.ArrayList(Edge) = .empty,
    open_count: usize = 0,
    discarded_candidate_count: usize = 0,
    discarded_candidate_identities: [512]u32 = undefined,
    published_resource_count: usize = 0,
    closed_resource_count: usize = 0,
    closed_resource_identities: [512]u32 = undefined,
    injected_open_error: ?error{ AccessDenied, InjectedOpenFailure } = null,
    inject_publish_failure: bool = false,
    fail_publish_attempt: ?usize = null,
    publish_attempt_count: usize = 0,
    next_token: usize = 0,
    lifecycle: [512]Lifecycle = @splat(.unused),
    token_identity: [512]u32 = undefined,
    invalidated_reactions: [512]Reaction = undefined,
    invalidated_reaction_count: usize = 0,
    comparison_counters: ComparisonCounters = .{},

    fn deinit(backend: *WatchGraphTestBackend, gpa: Allocator) void {
        for (backend.lifecycle[0..backend.next_token]) |state| switch (state) {
            .discarded, .closed => {},
            .candidate, .published, .unused => @panic("Watch graph test backend leaked a resource"),
        };
        backend.edges.deinit(gpa);
        backend.* = undefined;
    }

    fn semanticIdentity(backend: *WatchGraphTestBackend, identity: u32) Identity {
        return .{
            .value = identity,
            .observation = 0,
            .counters = &backend.comparison_counters,
        };
    }

    fn basenameContext(backend: *WatchGraphTestBackend) BasenameContext {
        return .{ .counters = &backend.comparison_counters };
    }

    fn clearComparisonCounters(backend: *WatchGraphTestBackend) void {
        backend.comparison_counters = .{};
    }

    fn noteBasenameProbe(backend: *WatchGraphTestBackend) void {
        backend.comparison_counters.basename_probes += 1;
    }

    fn noteIdentityProbe(backend: *WatchGraphTestBackend) void {
        backend.comparison_counters.identity_probes += 1;
    }

    fn newCandidate(backend: *WatchGraphTestBackend, identity: u32) Candidate {
        const token = backend.next_token;
        backend.next_token += 1;
        backend.lifecycle[token] = .candidate;
        backend.token_identity[token] = identity;
        return .{
            .identity = .{
                .value = identity,
                .observation = token,
                .counters = &backend.comparison_counters,
            },
            .token = token,
        };
    }

    fn setRoot(backend: *WatchGraphTestBackend, root: Root, identity: ?u32) void {
        backend.roots[root] = identity;
    }

    fn setChild(
        backend: *WatchGraphTestBackend,
        gpa: Allocator,
        parent_identity: u32,
        basename: []const u8,
        child_identity: ?u32,
    ) !void {
        for (backend.edges.items) |*edge| {
            if (edge.parent_identity == parent_identity and
                std.mem.eql(u8, edge.basename, basename))
            {
                edge.child_identity = child_identity;
                return;
            }
        }
        try backend.edges.append(gpa, .{
            .parent_identity = parent_identity,
            .basename = basename,
            .child_identity = child_identity,
        });
    }

    fn openRoot(
        backend: *WatchGraphTestBackend,
        root: Root,
    ) error{ AccessDenied, InjectedOpenFailure }!?Candidate {
        backend.open_count += 1;
        if (backend.injected_open_error) |err| {
            backend.injected_open_error = null;
            return err;
        }
        return if (backend.roots[root]) |identity| backend.newCandidate(identity) else null;
    }

    fn openChild(
        backend: *WatchGraphTestBackend,
        parent: *const Resource,
        basename: []const u8,
    ) error{ AccessDenied, InjectedOpenFailure }!?Candidate {
        backend.open_count += 1;
        if (backend.lifecycle[parent.token] != .published) return error.InjectedOpenFailure;
        if (backend.injected_open_error) |err| {
            backend.injected_open_error = null;
            return err;
        }
        for (backend.edges.items) |edge| {
            if (edge.parent_identity == parent.identity.value and
                std.mem.eql(u8, edge.basename, basename))
            {
                return if (edge.child_identity) |identity| backend.newCandidate(identity) else null;
            }
        }
        return error.InjectedOpenFailure;
    }

    fn candidateIdentity(_: *WatchGraphTestBackend, candidate: Candidate) Identity {
        return candidate.identity;
    }

    fn publish(
        backend: *WatchGraphTestBackend,
        candidate: Candidate,
    ) error{InjectedPublishFailure}!Resource {
        assert(backend.lifecycle[candidate.token] == .candidate);
        const publish_attempt = backend.publish_attempt_count;
        backend.publish_attempt_count += 1;
        if (backend.inject_publish_failure or
            backend.fail_publish_attempt == publish_attempt)
        {
            backend.inject_publish_failure = false;
            backend.fail_publish_attempt = null;
            return error.InjectedPublishFailure;
        }
        backend.lifecycle[candidate.token] = .published;
        backend.published_resource_count += 1;
        return .{
            .identity = candidate.identity,
            .token = candidate.token,
        };
    }

    fn discardCandidate(backend: *WatchGraphTestBackend, candidate: Candidate) void {
        assert(backend.lifecycle[candidate.token] == .candidate);
        backend.lifecycle[candidate.token] = .discarded;
        backend.discarded_candidate_identities[backend.discarded_candidate_count] = candidate.identity.value;
        backend.discarded_candidate_count += 1;
    }

    fn closeResource(backend: *WatchGraphTestBackend, resource: *Resource) void {
        assert(backend.lifecycle[resource.token] == .published);
        backend.lifecycle[resource.token] = .closed;
        backend.closed_resource_identities[backend.closed_resource_count] = resource.identity.value;
        backend.closed_resource_count += 1;
    }

    fn wasDiscarded(backend: *const WatchGraphTestBackend, identity: u32) bool {
        return std.mem.indexOfScalar(
            u32,
            backend.discarded_candidate_identities[0..backend.discarded_candidate_count],
            identity,
        ) != null;
    }

    fn wasClosed(backend: *const WatchGraphTestBackend, identity: u32) bool {
        return std.mem.indexOfScalar(
            u32,
            backend.closed_resource_identities[0..backend.closed_resource_count],
            identity,
        ) != null;
    }

    fn invalidateReaction(backend: *WatchGraphTestBackend, reaction: Reaction) void {
        if (backend.wasReactionInvalidated(reaction)) return;
        backend.invalidated_reactions[backend.invalidated_reaction_count] = reaction;
        backend.invalidated_reaction_count += 1;
    }

    fn clearInvalidatedReactions(backend: *WatchGraphTestBackend) void {
        backend.invalidated_reaction_count = 0;
    }

    fn wasReactionInvalidated(
        backend: *const WatchGraphTestBackend,
        reaction: Reaction,
    ) bool {
        return std.mem.indexOfScalar(
            Reaction,
            backend.invalidated_reactions[0..backend.invalidated_reaction_count],
            reaction,
        ) != null;
    }

    fn outstandingCandidateCount(backend: *const WatchGraphTestBackend) usize {
        var count: usize = 0;
        for (backend.lifecycle[0..backend.next_token]) |state| {
            count += @intFromBool(state == .candidate);
        }
        return count;
    }

    fn liveResourceCount(backend: *const WatchGraphTestBackend) usize {
        var count: usize = 0;
        for (backend.lifecycle[0..backend.next_token]) |state| {
            count += @intFromBool(state == .published);
        }
        return count;
    }
};

test "Build.Watch platform identity backends bind the shared directory graph" {
    if (comptime @hasDecl(Watch, "DirectoryGraph") and
        @hasDecl(Watch, "WindowsDirectoryGraphBackend") and
        @hasDecl(Watch, "KqueueDirectoryGraphBackend") and
        @hasDecl(Watch, "watchDirectoryGraphBackendFor") and
        @hasDecl(Watch, "watchDirectoryGraphStateFor"))
    {
        const Graph = @field(Watch, "DirectoryGraph");
        const WindowsBackend = @field(Watch, "WindowsDirectoryGraphBackend");
        const KqueueBackend = @field(Watch, "KqueueDirectoryGraphBackend");
        const backendFor = @field(Watch, "watchDirectoryGraphBackendFor");
        const stateFor = @field(Watch, "watchDirectoryGraphStateFor");
        inline for (.{ WindowsBackend, KqueueBackend }) |Backend| {
            try std.testing.expect(Backend != void);
            try std.testing.expect(@sizeOf(Backend) > 0);
            try std.testing.expect(Backend.is_production);
            inline for (.{
                "openRoot",
                "openChild",
                "candidateIdentity",
                "publish",
                "discardCandidate",
                "closeResource",
                "invalidateReaction",
                "noteBasenameProbe",
                "noteIdentityProbe",
            }) |method_name| {
                try std.testing.expect(std.meta.hasFn(Backend, method_name));
            }
        }
        try std.testing.expect(backendFor(.windows) == WindowsBackend);
        const WindowsState = stateFor(.windows);
        try std.testing.expect(@hasField(WindowsState, "backend"));
        try std.testing.expect(@hasField(WindowsState, "graph"));
        try std.testing.expect(@FieldType(WindowsState, "backend") == WindowsBackend);
        try std.testing.expect(@FieldType(WindowsState, "graph") == Graph(WindowsBackend));
        inline for (.{
            .dragonfly,
            .freebsd,
            .netbsd,
            .openbsd,
            .ios,
            .tvos,
            .visionos,
            .watchos,
        }) |os_tag| {
            try std.testing.expect(backendFor(os_tag) == KqueueBackend);
            const State = stateFor(os_tag);
            try std.testing.expect(@hasField(State, "backend"));
            try std.testing.expect(@hasField(State, "graph"));
            try std.testing.expect(@FieldType(State, "backend") == KqueueBackend);
            try std.testing.expect(@FieldType(State, "graph") == Graph(KqueueBackend));
        }
    } else {
        return error.WatchDirectoryGraphPlatformAdapterUnavailable;
    }
}

test "Build.Watch directory graph scripted backend enforces ownership and errors" {
    const gpa = std.testing.allocator;
    var backend: WatchGraphTestBackend = .{};
    defer backend.deinit(gpa);
    backend.setRoot(0, 1);
    try backend.setChild(gpa, 1, "missing", null);

    const first_identity: WatchGraphTestBackend.Identity = .{
        .value = 7,
        .observation = 1,
        .counters = &backend.comparison_counters,
    };
    const second_identity: WatchGraphTestBackend.Identity = .{
        .value = 7,
        .observation = 2,
        .counters = &backend.comparison_counters,
    };
    try std.testing.expect(WatchGraphTestBackend.IdentityContext.eql(
        .{},
        first_identity,
        second_identity,
        0,
    ));
    try std.testing.expectEqual(
        WatchGraphTestBackend.IdentityContext.hash(.{}, first_identity),
        WatchGraphTestBackend.IdentityContext.hash(.{}, second_identity),
    );
    const basename_context = backend.basenameContext();
    try std.testing.expectEqual(
        basename_context.hash("same"),
        basename_context.hash("same"),
    );
    try std.testing.expect(basename_context.eql("same", "same", 0));
    try std.testing.expect(backend.comparison_counters.basename_hashes > 0);
    try std.testing.expect(backend.comparison_counters.basename_eqls > 0);
    backend.noteBasenameProbe();
    backend.noteIdentityProbe();
    try std.testing.expectEqual(@as(usize, 1), backend.comparison_counters.basename_probes);
    try std.testing.expectEqual(@as(usize, 1), backend.comparison_counters.identity_probes);

    const root_candidate = (try backend.openRoot(0)).?;
    var root_resource = try backend.publish(root_candidate);
    try std.testing.expect((try backend.openChild(&root_resource, "missing")) == null);
    try std.testing.expectError(
        error.InjectedOpenFailure,
        backend.openChild(&root_resource, "unknown"),
    );

    backend.injected_open_error = error.AccessDenied;
    try std.testing.expectError(error.AccessDenied, backend.openRoot(0));
    backend.inject_publish_failure = true;
    const failed_candidate = backend.newCandidate(9);
    try std.testing.expectError(
        error.InjectedPublishFailure,
        backend.publish(failed_candidate),
    );
    backend.discardCandidate(failed_candidate);
    try std.testing.expect(backend.wasDiscarded(9));
    backend.closeResource(&root_resource);
    try std.testing.expect(backend.wasClosed(1));
}

test "Build.Watch directory graph constructs complete guarded path chains" {
    if (comptime @hasDecl(Watch, "DirectoryGraph")) {
        const Graph = @field(Watch, "DirectoryGraph")(WatchGraphTestBackend);
        const gpa = std.testing.allocator;
        var backend: WatchGraphTestBackend = .{};
        defer backend.deinit(gpa);
        backend.setRoot(0, 1);
        backend.setRoot(1, 10);
        backend.setRoot(2, 20);
        backend.setRoot(3, 30);
        backend.setRoot(4, 1);
        backend.setRoot(5, 50);
        backend.setRoot(6, 60);
        backend.setRoot(7, 70);
        try backend.setChild(gpa, 1, "a", 2);
        try backend.setChild(gpa, 2, "b", 3);
        try backend.setChild(gpa, 3, "c", 4);
        try backend.setChild(gpa, 10, "a", 11);
        try backend.setChild(gpa, 11, "b", 12);
        try backend.setChild(gpa, 12, "c", 13);
        try backend.setChild(gpa, 20, "owned", 21);
        try backend.setChild(gpa, 21, "path", 22);
        try backend.setChild(gpa, 30, "d", 31);
        try backend.setChild(gpa, 50, "b", 51);
        try backend.setChild(gpa, 60, "a", 61);
        try backend.setChild(gpa, 61, "c", 62);
        try backend.setChild(gpa, 70, "a", 71);
        try backend.setChild(gpa, 71, "c", 72);

        var graph = Graph.init(&backend);
        var graph_live = true;
        defer if (graph_live) graph.deinit(gpa);

        const root_node = try graph.addPath(gpa, .posix, 0, "");
        const aliased_root_node = try graph.addPath(gpa, .posix, 4, "");
        try std.testing.expect(graph.pathMatches(root_node, &.{}));
        try std.testing.expect(graph.pathMatches(aliased_root_node, &.{}));

        const posix_leaf = try graph.addPath(gpa, .posix, 0, "a//./b/c");
        try std.testing.expect(graph.pathMatches(posix_leaf, &.{ "a", "b", "c" }));
        try std.testing.expect(graph.samePath(
            try graph.addPath(gpa, .posix, 0, "a/b"),
            graph.pathAncestor(posix_leaf, 1),
        ));

        const windows_leaf = try graph.addPath(gpa, .windows, 1, "a\\b/c");
        try std.testing.expect(graph.pathMatches(windows_leaf, &.{ "a", "b", "c" }));

        const mutable_path = try gpa.dupe(u8, "owned/path");
        defer gpa.free(mutable_path);
        const owned_leaf = try graph.addPath(gpa, .posix, 2, mutable_path);
        @memset(mutable_path, 'x');
        try std.testing.expect(graph.pathMatches(owned_leaf, &.{ "owned", "path" }));

        const normalized_leaf = try graph.addPath(gpa, .posix, 3, "a/../d");
        try std.testing.expect(graph.pathMatches(normalized_leaf, &.{"d"}));
        try std.testing.expect(graph.samePath(
            try graph.addPath(gpa, .posix, 3, "a/b/../.."),
            graph.findPath(.posix, 3, "").?,
        ));
        try std.testing.expect(graph.samePath(
            try graph.addPath(gpa, .windows, 5, "a\\..\\b"),
            try graph.addPath(gpa, .windows, 5, "b"),
        ));
        try std.testing.expect(graph.pathMatches(
            try graph.addPath(gpa, .posix, 6, "a/b/../c"),
            &.{ "a", "c" },
        ));
        try std.testing.expect(graph.pathMatches(
            try graph.addPath(gpa, .windows, 7, "a\\b\\..\\c"),
            &.{ "a", "c" },
        ));

        inline for (.{
            .{ .posix, "../outside" },
            .{ .posix, "a/../../outside" },
            .{ .windows, "..\\outside" },
            .{ .windows, "a\\..\\..\\outside" },
        }) |row| {
            try std.testing.expectError(
                error.PathEscapesWatchRoot,
                graph.addPath(gpa, row[0], 0, row[1]),
            );
        }
        inline for (.{
            .{ .posix, "/absolute" },
            .{ .windows, "C:\\absolute" },
            .{ .windows, "C:relative" },
            .{ .windows, "\\rooted" },
            .{ .windows, "/rooted" },
            .{ .windows, "\\\\server\\share" },
        }) |row| {
            try std.testing.expectError(
                error.AbsoluteWatchPath,
                graph.addPath(gpa, row[0], 0, row[1]),
            );
        }

        try graph.resolveAll(gpa);
        try std.testing.expectEqual(@as(usize, 22), backend.open_count);
        try std.testing.expectEqual(@as(usize, 21), graph.resourceCount());
        try std.testing.expectEqual(@as(usize, 22), graph.boundNodeCount());
        try std.testing.expectEqual(
            @as(usize, 2),
            graph.resourceAliasCount(backend.semanticIdentity(1)),
        );
        try std.testing.expectEqual(@as(usize, 1), backend.discarded_candidate_count);
        try std.testing.expect(backend.wasDiscarded(1));
        try std.testing.expect(graph.allBoundNodesHaveLiveGuards());

        graph.deinit(gpa);
        graph_live = false;
        try std.testing.expectEqual(@as(usize, 21), backend.closed_resource_count);
    } else {
        return error.WatchDirectoryGraphUnavailable;
    }
}

test "Build.Watch directory graph recovers missing chains only after parent events" {
    if (comptime @hasDecl(Watch, "DirectoryGraph")) {
        const Graph = @field(Watch, "DirectoryGraph")(WatchGraphTestBackend);
        const gpa = std.testing.allocator;
        var backend: WatchGraphTestBackend = .{};
        defer backend.deinit(gpa);
        backend.setRoot(0, 1);
        backend.setRoot(1, 10);
        try backend.setChild(gpa, 1, "a", 2);
        try backend.setChild(gpa, 2, "b", null);
        try backend.setChild(gpa, 10, "x", 11);
        try backend.setChild(gpa, 11, "y", null);

        var graph = Graph.init(&backend);
        var graph_live = true;
        defer if (graph_live) graph.deinit(gpa);
        const first_leaf = try graph.addPath(gpa, .posix, 0, "a/b/c");
        const second_leaf = try graph.addPath(gpa, .posix, 1, "x/y/z");
        try graph.addReaction(gpa, first_leaf, 101);
        try graph.addReaction(gpa, second_leaf, 202);
        try graph.resolveAll(gpa);

        const first_missing = graph.pathAncestor(first_leaf, 1);
        const first_bound_parent = graph.pathAncestor(first_leaf, 2);
        const second_missing = graph.pathAncestor(second_leaf, 1);
        const second_bound_parent = graph.pathAncestor(second_leaf, 2);
        try std.testing.expectEqual(Graph.Node.State.blocked, graph.nodeState(first_leaf));
        try std.testing.expectEqual(Graph.Node.State.missing, graph.nodeState(first_missing));
        try std.testing.expectEqual(Graph.Node.State.blocked, graph.nodeState(second_leaf));
        try std.testing.expectEqual(Graph.Node.State.missing, graph.nodeState(second_missing));
        try std.testing.expect(graph.nodeHasLiveGuard(first_bound_parent));
        try std.testing.expect(graph.nodeHasLiveGuard(second_bound_parent));
        try std.testing.expectEqual(@as(usize, 6), backend.open_count);
        try std.testing.expectEqual(@as(usize, 4), graph.resourceCount());

        try graph.repairPending(gpa);
        try std.testing.expectEqual(@as(usize, 6), backend.open_count);
        graph.noteChildChanged(first_bound_parent, "y");
        graph.noteChildChanged(second_bound_parent, "b");
        try graph.repairPending(gpa);
        try std.testing.expectEqual(@as(usize, 6), backend.open_count);

        var delivered_name = [_]u8{'b'};
        graph.noteChildChanged(first_bound_parent, &delivered_name);
        delivered_name[0] = 'q';
        try graph.repairPending(gpa);
        try std.testing.expectEqual(@as(usize, 7), backend.open_count);
        try std.testing.expectEqual(Graph.Node.State.missing, graph.nodeState(first_missing));
        try std.testing.expect(!backend.wasReactionInvalidated(101));

        try backend.setChild(gpa, 2, "b", 3);
        try backend.setChild(gpa, 3, "c", 4);
        try graph.repairPending(gpa);
        try std.testing.expectEqual(@as(usize, 7), backend.open_count);
        graph.noteChildChanged(first_bound_parent, "b");
        try graph.repairPending(gpa);
        try std.testing.expectEqual(@as(usize, 9), backend.open_count);
        try std.testing.expectEqual(@as(?u32, 4), graph.nodeIdentity(first_leaf));
        try std.testing.expect(backend.wasReactionInvalidated(101));
        try std.testing.expect(!backend.wasReactionInvalidated(202));

        backend.clearInvalidatedReactions();
        try backend.setChild(gpa, 11, "y", 12);
        try backend.setChild(gpa, 12, "z", 13);
        graph.noteChildChanged(second_bound_parent, "y");
        try graph.repairPending(gpa);
        try std.testing.expectEqual(@as(usize, 11), backend.open_count);
        try std.testing.expect(!backend.wasReactionInvalidated(101));
        try std.testing.expect(backend.wasReactionInvalidated(202));

        const active_resource_count = graph.resourceCount();
        graph.deinit(gpa);
        graph_live = false;
        try std.testing.expectEqual(active_resource_count, backend.closed_resource_count);
    } else {
        return error.WatchDirectoryGraphUnavailable;
    }
}

test "Build.Watch directory graph rolls back initial resource publication" {
    if (comptime @hasDecl(Watch, "DirectoryGraph")) {
        const Graph = @field(Watch, "DirectoryGraph")(WatchGraphTestBackend);
        const gpa = std.testing.allocator;
        var backend: WatchGraphTestBackend = .{};
        defer backend.deinit(gpa);
        backend.setRoot(0, 1);
        var graph = Graph.init(&backend);
        var graph_live = true;
        defer if (graph_live) graph.deinit(gpa);
        const root_node = try graph.addPath(gpa, .posix, 0, "");

        backend.inject_publish_failure = true;
        try std.testing.expectError(error.InjectedPublishFailure, graph.resolveAll(gpa));
        try std.testing.expect(graph.nodeIdentity(root_node) == null);
        try std.testing.expectEqual(@as(usize, 0), graph.resourceCount());
        try std.testing.expectEqual(@as(usize, 1), backend.discarded_candidate_count);
        try std.testing.expect(backend.wasDiscarded(1));
        try std.testing.expectEqual(@as(usize, 0), backend.closed_resource_count);

        try graph.resolveAll(gpa);
        try std.testing.expectEqual(@as(?u32, 1), graph.nodeIdentity(root_node));
        try std.testing.expect(graph.nodeHasLiveGuard(root_node));
        try std.testing.expectEqual(@as(usize, 1), graph.resourceCount());
        graph.deinit(gpa);
        graph_live = false;
        try std.testing.expectEqual(@as(usize, 1), backend.closed_resource_count);
        try std.testing.expect(backend.wasClosed(1));
    } else {
        return error.WatchDirectoryGraphUnavailable;
    }
}

test "Build.Watch directory graph rolls back failed resource publication" {
    if (comptime @hasDecl(Watch, "DirectoryGraph")) {
        const Graph = @field(Watch, "DirectoryGraph")(WatchGraphTestBackend);
        const gpa = std.testing.allocator;
        var backend: WatchGraphTestBackend = .{};
        defer backend.deinit(gpa);
        backend.setRoot(0, 1);
        try backend.setChild(gpa, 1, "a", 2);
        try backend.setChild(gpa, 2, "b", 3);

        var graph = Graph.init(&backend);
        var graph_live = true;
        defer if (graph_live) graph.deinit(gpa);
        const leaf = try graph.addPath(gpa, .posix, 0, "a/b");
        try graph.addReaction(gpa, leaf, 250);
        try graph.resolveAll(gpa);
        try std.testing.expectEqual(@as(usize, 3), graph.resourceCount());
        backend.clearInvalidatedReactions();

        try backend.setChild(gpa, 2, "b", 4);
        graph.noteChildChanged(graph.pathAncestor(leaf, 1), "b");
        backend.inject_publish_failure = true;
        try std.testing.expectError(
            error.InjectedPublishFailure,
            graph.repairPending(gpa),
        );
        try std.testing.expectEqual(@as(?u32, 3), graph.nodeIdentity(leaf));
        try std.testing.expectEqual(@as(usize, 3), graph.resourceCount());
        try std.testing.expectEqual(@as(usize, 0), backend.closed_resource_count);
        try std.testing.expectEqual(@as(usize, 1), backend.discarded_candidate_count);
        try std.testing.expect(backend.wasDiscarded(4));
        try std.testing.expect(!backend.wasReactionInvalidated(250));

        try graph.repairPending(gpa);
        try std.testing.expectEqual(@as(?u32, 4), graph.nodeIdentity(leaf));
        try std.testing.expectEqual(@as(usize, 3), graph.resourceCount());
        try std.testing.expect(backend.wasClosed(3));
        try std.testing.expect(backend.wasReactionInvalidated(250));

        backend.clearInvalidatedReactions();
        try backend.setChild(gpa, 2, "b", 5);
        graph.noteChildChanged(graph.pathAncestor(leaf, 1), "b");
        backend.injected_open_error = error.AccessDenied;
        try std.testing.expectError(error.AccessDenied, graph.repairPending(gpa));
        try std.testing.expectEqual(@as(?u32, 4), graph.nodeIdentity(leaf));
        try std.testing.expect(!backend.wasReactionInvalidated(250));
        try graph.repairPending(gpa);
        try std.testing.expectEqual(@as(?u32, 5), graph.nodeIdentity(leaf));
        try std.testing.expect(backend.wasClosed(4));
        try std.testing.expect(backend.wasReactionInvalidated(250));

        graph.deinit(gpa);
        graph_live = false;
        try std.testing.expectEqual(@as(usize, 5), backend.closed_resource_count);
        inline for (.{ 1, 2, 3, 4, 5 }) |identity| {
            try std.testing.expect(backend.wasClosed(identity));
        }
    } else {
        return error.WatchDirectoryGraphUnavailable;
    }
}

test "Build.Watch directory graph rolls back every setup allocation failure" {
    if (comptime @hasDecl(Watch, "DirectoryGraph")) {
        const Graph = @field(Watch, "DirectoryGraph")(WatchGraphTestBackend);
        const gpa = std.testing.allocator;

        const run = struct {
            fn run(backing_allocator: Allocator, fail_index: ?usize) !usize {
                var allocator_state = std.testing.FailingAllocator.init(backing_allocator, .{
                    .fail_index = fail_index orelse std.math.maxInt(usize),
                });
                const allocator = allocator_state.allocator();
                var backend: WatchGraphTestBackend = .{};
                defer backend.deinit(backing_allocator);
                backend.setRoot(0, 1);
                backend.setRoot(1, 2);
                try backend.setChild(backing_allocator, 1, "left", 10);
                try backend.setChild(backing_allocator, 2, "right", 10);
                try backend.setChild(backing_allocator, 10, "child", 11);

                var graph = Graph.init(&backend);
                var graph_live = true;
                defer if (graph_live) graph.deinit(allocator);
                const setup_result = setup: {
                    const left = graph.addPath(allocator, .posix, 0, "left/child") catch |err| break :setup err;
                    const right = graph.addPath(allocator, .posix, 1, "right/child") catch |err| break :setup err;
                    graph.addReaction(allocator, left, 601) catch |err| break :setup err;
                    graph.addReaction(allocator, right, 602) catch |err| break :setup err;
                    graph.resolveAll(allocator) catch |err| break :setup err;
                    break :setup null;
                };

                if (fail_index) |_| {
                    try std.testing.expectEqual(error.OutOfMemory, setup_result.?);
                    try std.testing.expect(allocator_state.has_induced_failure);
                    try std.testing.expectEqual(
                        @as(usize, 0),
                        backend.outstandingCandidateCount(),
                    );
                    try std.testing.expectEqual(
                        graph.resourceCount(),
                        backend.liveResourceCount(),
                    );
                } else {
                    try std.testing.expect(setup_result == null);
                    try std.testing.expectEqual(@as(usize, 4), graph.resourceCount());
                    try std.testing.expectEqual(@as(usize, 2), backend.discarded_candidate_count);
                }

                graph.deinit(allocator);
                graph_live = false;
                try std.testing.expectEqual(@as(usize, 0), backend.liveResourceCount());
                try std.testing.expectEqual(
                    allocator_state.allocated_bytes,
                    allocator_state.freed_bytes,
                );
                return allocator_state.alloc_index;
            }
        }.run;

        const allocation_count = try run(gpa, null);
        try std.testing.expect(allocation_count > 0);
        for (0..allocation_count) |fail_index| {
            _ = try run(gpa, fail_index);
        }
    } else {
        return error.WatchDirectoryGraphUnavailable;
    }
}

test "Build.Watch directory graph rolls back every allocation failure" {
    if (comptime @hasDecl(Watch, "DirectoryGraph")) {
        const Graph = @field(Watch, "DirectoryGraph")(WatchGraphTestBackend);
        const gpa = std.testing.allocator;

        const Campaign = struct {
            const Scenario = enum { alias, deep };

            fn run(
                comptime scenario: Scenario,
                backing_allocator: Allocator,
                fail_offset: ?usize,
                repair_allocation_count: *usize,
            ) !void {
                var allocator_state = std.testing.FailingAllocator.init(backing_allocator, .{
                    .fail_index = std.math.maxInt(usize),
                });
                const allocator = allocator_state.allocator();
                var backend: WatchGraphTestBackend = .{};
                defer backend.deinit(backing_allocator);
                var graph = Graph.init(&backend);
                var graph_live = true;
                defer if (graph_live) graph.deinit(allocator);

                const target_leaf = switch (scenario) {
                    .alias => target: {
                        backend.setRoot(0, 1);
                        backend.setRoot(1, 2);
                        try backend.setChild(backing_allocator, 1, "left", 10);
                        try backend.setChild(backing_allocator, 2, "right", 20);
                        const left = try graph.addPath(allocator, .posix, 0, "left");
                        const right = try graph.addPath(allocator, .posix, 1, "right");
                        try graph.addReaction(allocator, left, 501);
                        try graph.addReaction(allocator, right, 502);
                        break :target right;
                    },
                    .deep => target: {
                        backend.setRoot(0, 1);
                        try backend.setChild(backing_allocator, 1, "a", 2);
                        try backend.setChild(backing_allocator, 2, "b", 3);
                        try backend.setChild(backing_allocator, 3, "c", 4);
                        try backend.setChild(backing_allocator, 4, "d", 5);
                        try backend.setChild(backing_allocator, 4, "e", 6);
                        const first = try graph.addPath(allocator, .posix, 0, "a/b/c/d");
                        const second = try graph.addPath(allocator, .posix, 0, "a/b/c/e");
                        try graph.addReaction(allocator, first, 511);
                        try graph.addReaction(allocator, second, 512);
                        break :target first;
                    },
                };
                try graph.resolveAll(allocator);
                backend.clearInvalidatedReactions();

                switch (scenario) {
                    .alias => {
                        try backend.setChild(backing_allocator, 2, "right", 10);
                        graph.noteChildChanged(graph.pathAncestor(target_leaf, 1), "right");
                    },
                    .deep => {
                        try backend.setChild(backing_allocator, 2, "b", 30);
                        try backend.setChild(backing_allocator, 30, "c", 40);
                        try backend.setChild(backing_allocator, 40, "d", 50);
                        try backend.setChild(backing_allocator, 40, "e", 60);
                        graph.noteChildChanged(graph.pathAncestor(target_leaf, 3), "b");
                    },
                }

                const repair_start = allocator_state.alloc_index;
                if (fail_offset) |offset| {
                    allocator_state.fail_index = repair_start + offset;
                    try std.testing.expectError(
                        error.OutOfMemory,
                        graph.repairPending(allocator),
                    );
                    try std.testing.expect(allocator_state.has_induced_failure);
                    try std.testing.expectEqual(
                        @as(usize, 0),
                        backend.outstandingCandidateCount(),
                    );
                    try std.testing.expectEqual(
                        graph.resourceCount(),
                        backend.liveResourceCount(),
                    );
                    switch (scenario) {
                        .alias => {
                            try std.testing.expectEqual(@as(?u32, 20), graph.nodeIdentity(target_leaf));
                            try std.testing.expect(graph.nodeHasLiveGuard(target_leaf));
                            try std.testing.expectEqual(@as(usize, 4), graph.resourceCount());
                            try std.testing.expect(!backend.wasReactionInvalidated(501));
                            try std.testing.expect(!backend.wasReactionInvalidated(502));
                        },
                        .deep => {
                            try std.testing.expectEqual(@as(?u32, 5), graph.nodeIdentity(target_leaf));
                            try std.testing.expectEqual(
                                @as(?u32, 6),
                                graph.nodeIdentity(graph.findPath(.posix, 0, "a/b/c/e").?),
                            );
                            try std.testing.expect(graph.nodeHasLiveGuard(target_leaf));
                            try std.testing.expectEqual(@as(usize, 6), graph.resourceCount());
                            try std.testing.expect(!backend.wasReactionInvalidated(511));
                            try std.testing.expect(!backend.wasReactionInvalidated(512));
                        },
                    }
                    allocator_state.fail_index = std.math.maxInt(usize);
                    try graph.repairPending(allocator);
                } else {
                    try graph.repairPending(allocator);
                    repair_allocation_count.* = allocator_state.alloc_index - repair_start;
                }

                switch (scenario) {
                    .alias => {
                        try std.testing.expectEqual(@as(?u32, 10), graph.nodeIdentity(target_leaf));
                        try std.testing.expect(backend.wasReactionInvalidated(502));
                    },
                    .deep => {
                        try std.testing.expectEqual(@as(?u32, 50), graph.nodeIdentity(target_leaf));
                        try std.testing.expectEqual(
                            @as(?u32, 60),
                            graph.nodeIdentity(graph.findPath(.posix, 0, "a/b/c/e").?),
                        );
                        try std.testing.expect(backend.wasReactionInvalidated(511));
                        try std.testing.expect(backend.wasReactionInvalidated(512));
                    },
                }

                graph.deinit(allocator);
                graph_live = false;
                try std.testing.expectEqual(
                    allocator_state.allocated_bytes,
                    allocator_state.freed_bytes,
                );
            }
        };

        inline for (.{ Campaign.Scenario.alias, Campaign.Scenario.deep }) |scenario| {
            var repair_allocation_count: usize = 0;
            try Campaign.run(scenario, gpa, null, &repair_allocation_count);
            for (0..repair_allocation_count) |fail_offset| {
                try Campaign.run(scenario, gpa, fail_offset, &repair_allocation_count);
            }
        }
    } else {
        return error.WatchDirectoryGraphUnavailable;
    }
}

test "Build.Watch directory graph rebinds every descendant after ancestor replacement" {
    if (comptime @hasDecl(Watch, "DirectoryGraph")) {
        const Graph = @field(Watch, "DirectoryGraph")(WatchGraphTestBackend);
        const gpa = std.testing.allocator;
        var backend: WatchGraphTestBackend = .{};
        defer backend.deinit(gpa);
        backend.setRoot(0, 1);
        backend.setRoot(1, 100);
        try backend.setChild(gpa, 1, "a", 2);
        try backend.setChild(gpa, 2, "b", 3);
        try backend.setChild(gpa, 3, "c", 4);
        try backend.setChild(gpa, 4, "d", 5);
        try backend.setChild(gpa, 4, "e", 6);
        try backend.setChild(gpa, 3, "missing", null);
        try backend.setChild(gpa, 100, "unrelated", 101);

        var graph = Graph.init(&backend);
        var graph_live = true;
        defer if (graph_live) graph.deinit(gpa);
        const first_leaf = try graph.addPath(gpa, .posix, 0, "a/b/c/d");
        const second_leaf = try graph.addPath(gpa, .posix, 0, "a/b/c/e");
        const blocked_leaf = try graph.addPath(gpa, .posix, 0, "a/b/missing/x");
        const unrelated_leaf = try graph.addPath(gpa, .posix, 1, "unrelated");
        try graph.addReaction(gpa, first_leaf, 301);
        try graph.addReaction(gpa, second_leaf, 302);
        try graph.addReaction(gpa, blocked_leaf, 303);
        try graph.addReaction(gpa, unrelated_leaf, 999);
        try graph.resolveAll(gpa);
        try std.testing.expectEqual(@as(usize, 9), backend.open_count);

        const replaced_node = graph.pathAncestor(first_leaf, 2);
        const guarding_parent = graph.pathAncestor(first_leaf, 3);
        backend.clearInvalidatedReactions();

        try backend.setChild(gpa, 2, "b", 30);
        try backend.setChild(gpa, 30, "c", 40);
        try backend.setChild(gpa, 40, "d", 50);
        try backend.setChild(gpa, 40, "e", 60);
        try backend.setChild(gpa, 30, "missing", 70);
        try backend.setChild(gpa, 70, "x", 80);
        graph.noteChildChanged(guarding_parent, "b");
        backend.fail_publish_attempt = backend.publish_attempt_count + 1;
        try std.testing.expectError(error.InjectedPublishFailure, graph.repairPending(gpa));
        try std.testing.expectEqual(@as(?u32, 3), graph.nodeIdentity(replaced_node));
        try std.testing.expectEqual(@as(?u32, 5), graph.nodeIdentity(first_leaf));
        try std.testing.expectEqual(@as(?u32, 6), graph.nodeIdentity(second_leaf));
        try std.testing.expect(graph.nodeIdentity(blocked_leaf) == null);
        try std.testing.expect(graph.nodeHasLiveGuard(replaced_node));
        try std.testing.expect(graph.nodeHasLiveGuard(first_leaf));
        try std.testing.expect(graph.nodeHasLiveGuard(second_leaf));
        try std.testing.expectEqual(@as(usize, 8), graph.resourceCount());
        try std.testing.expectEqual(@as(usize, 0), backend.outstandingCandidateCount());
        try std.testing.expectEqual(graph.resourceCount(), backend.liveResourceCount());
        try std.testing.expectEqual(@as(usize, 0), backend.invalidated_reaction_count);
        try std.testing.expect(backend.wasClosed(30));
        try std.testing.expect(backend.wasDiscarded(40));
        inline for (.{ 3, 4, 5, 6 }) |identity| {
            try std.testing.expect(!backend.wasClosed(identity));
        }

        try graph.repairPending(gpa);
        try std.testing.expectEqual(@as(?u32, 30), graph.nodeIdentity(replaced_node));
        try std.testing.expectEqual(@as(?u32, 50), graph.nodeIdentity(first_leaf));
        try std.testing.expectEqual(@as(?u32, 60), graph.nodeIdentity(second_leaf));
        try std.testing.expectEqual(@as(?u32, 80), graph.nodeIdentity(blocked_leaf));
        try std.testing.expectEqual(@as(usize, 17), backend.open_count);
        try std.testing.expect(backend.wasReactionInvalidated(301));
        try std.testing.expect(backend.wasReactionInvalidated(302));
        try std.testing.expect(backend.wasReactionInvalidated(303));
        try std.testing.expect(!backend.wasReactionInvalidated(999));
        inline for (.{ 3, 4, 5, 6 }) |identity| {
            try std.testing.expect(backend.wasClosed(identity));
        }
        inline for (.{ 40, 50, 60, 70, 80 }) |identity| {
            try std.testing.expect(!backend.wasClosed(identity));
        }

        backend.clearInvalidatedReactions();
        const close_count_before_same_identity = backend.closed_resource_count;
        const resource_count_before_same_identity = graph.resourceCount();
        graph.noteChildChanged(guarding_parent, "b");
        try graph.repairPending(gpa);
        try std.testing.expectEqual(@as(usize, 18), backend.open_count);
        try std.testing.expectEqual(@as(usize, 2), backend.discarded_candidate_count);
        try std.testing.expect(backend.wasDiscarded(30));
        try std.testing.expectEqual(
            close_count_before_same_identity,
            backend.closed_resource_count,
        );
        try std.testing.expectEqual(resource_count_before_same_identity, graph.resourceCount());
        try std.testing.expect(graph.nodeHasLiveGuard(replaced_node));
        try std.testing.expectEqual(@as(usize, 0), backend.invalidated_reaction_count);

        graph.deinit(gpa);
        graph_live = false;
        try std.testing.expectEqual(@as(usize, 15), backend.closed_resource_count);
        inline for (.{ 1, 2, 30, 40, 50, 60, 70, 80, 100, 101 }) |identity| {
            try std.testing.expect(backend.wasClosed(identity));
        }
    } else {
        return error.WatchDirectoryGraphUnavailable;
    }
}

test "Build.Watch directory graph preserves logical aliases across identity divergence" {
    if (comptime @hasDecl(Watch, "DirectoryGraph")) {
        const Graph = @field(Watch, "DirectoryGraph")(WatchGraphTestBackend);
        const gpa = std.testing.allocator;
        var backend: WatchGraphTestBackend = .{};
        defer backend.deinit(gpa);
        backend.setRoot(0, 1);
        backend.setRoot(1, 2);
        try backend.setChild(gpa, 1, "left", 10);
        try backend.setChild(gpa, 2, "right", 10);
        try backend.setChild(gpa, 10, "child", 11);

        var graph = Graph.init(&backend);
        var graph_live = true;
        defer if (graph_live) graph.deinit(gpa);
        const left = try graph.addPath(gpa, .posix, 0, "left/child");
        const right = try graph.addPath(gpa, .posix, 1, "right/child");
        try graph.addReaction(gpa, left, 401);
        try graph.addReaction(gpa, right, 402);
        try graph.resolveAll(gpa);
        try std.testing.expectEqual(@as(usize, 6), backend.open_count);
        try std.testing.expectEqual(@as(usize, 4), graph.resourceCount());
        try std.testing.expectEqual(
            @as(usize, 2),
            graph.resourceAliasCount(backend.semanticIdentity(10)),
        );
        try std.testing.expectEqual(
            @as(usize, 2),
            graph.resourceAliasCount(backend.semanticIdentity(11)),
        );
        try std.testing.expectEqual(@as(usize, 2), backend.discarded_candidate_count);
        try std.testing.expect(backend.wasDiscarded(10));
        try std.testing.expect(backend.wasDiscarded(11));

        backend.clearInvalidatedReactions();
        try backend.setChild(gpa, 2, "right", 20);
        try backend.setChild(gpa, 20, "child", 21);
        graph.noteChildChanged(graph.pathAncestor(right, 2), "right");
        try graph.repairPending(gpa);
        try std.testing.expectEqual(@as(?u32, 11), graph.nodeIdentity(left));
        try std.testing.expectEqual(@as(?u32, 21), graph.nodeIdentity(right));
        try std.testing.expect(!backend.wasReactionInvalidated(401));
        try std.testing.expect(backend.wasReactionInvalidated(402));
        try std.testing.expectEqual(@as(usize, 8), backend.open_count);
        try std.testing.expectEqual(@as(usize, 6), graph.resourceCount());
        try std.testing.expectEqual(@as(usize, 0), backend.closed_resource_count);

        backend.clearInvalidatedReactions();
        try backend.setChild(gpa, 2, "right", 10);
        graph.noteChildChanged(graph.pathAncestor(right, 2), "right");
        try graph.repairPending(gpa);
        try std.testing.expectEqual(@as(usize, 10), backend.open_count);
        try std.testing.expectEqual(@as(usize, 4), graph.resourceCount());
        try std.testing.expectEqual(
            @as(usize, 2),
            graph.resourceAliasCount(backend.semanticIdentity(10)),
        );
        try std.testing.expectEqual(
            @as(usize, 2),
            graph.resourceAliasCount(backend.semanticIdentity(11)),
        );
        try std.testing.expect(!backend.wasReactionInvalidated(401));
        try std.testing.expect(backend.wasReactionInvalidated(402));
        try std.testing.expectEqual(@as(usize, 4), backend.discarded_candidate_count);
        try std.testing.expectEqual(@as(usize, 2), backend.closed_resource_count);
        try std.testing.expect(backend.wasClosed(20));
        try std.testing.expect(backend.wasClosed(21));
        try std.testing.expect(!backend.wasClosed(10));
        try std.testing.expect(!backend.wasClosed(11));

        backend.clearInvalidatedReactions();
        const close_count_before_same_identity = backend.closed_resource_count;
        const resource_count_before_same_identity = graph.resourceCount();
        graph.noteChildChanged(graph.pathAncestor(left, 2), "left");
        try graph.repairPending(gpa);
        try std.testing.expectEqual(@as(usize, 11), backend.open_count);
        try std.testing.expectEqual(@as(usize, 5), backend.discarded_candidate_count);
        try std.testing.expectEqual(
            close_count_before_same_identity,
            backend.closed_resource_count,
        );
        try std.testing.expectEqual(resource_count_before_same_identity, graph.resourceCount());
        try std.testing.expect(graph.nodeHasLiveGuard(graph.pathAncestor(left, 1)));
        try std.testing.expect(graph.nodeHasLiveGuard(left));
        try std.testing.expectEqual(@as(?u32, 11), graph.nodeIdentity(left));
        try std.testing.expectEqual(@as(usize, 0), backend.invalidated_reaction_count);

        graph.deinit(gpa);
        graph_live = false;
        try std.testing.expectEqual(@as(usize, 6), backend.closed_resource_count);
        inline for (.{ 1, 2, 10, 11, 20, 21 }) |identity| {
            try std.testing.expect(backend.wasClosed(identity));
        }
    } else {
        return error.WatchDirectoryGraphUnavailable;
    }
}

test "Build.Watch directory graph scopes repair work to the pending subtree" {
    if (comptime @hasDecl(Watch, "DirectoryGraph")) {
        const Graph = @field(Watch, "DirectoryGraph")(WatchGraphTestBackend);
        const gpa = std.testing.allocator;
        const sibling_count = 64;
        var backend: WatchGraphTestBackend = .{};
        defer backend.deinit(gpa);
        backend.setRoot(0, 1);

        var branch_names: [sibling_count][]u8 = undefined;
        var path_names: [sibling_count][]u8 = undefined;
        var branch_name_count: usize = 0;
        var path_name_count: usize = 0;
        defer {
            for (branch_names[0..branch_name_count]) |name| gpa.free(name);
            for (path_names[0..path_name_count]) |name| gpa.free(name);
        }

        var graph = Graph.init(&backend);
        var graph_live = true;
        defer if (graph_live) graph.deinit(gpa);
        for (0..sibling_count) |index| {
            const branch_name = try std.fmt.allocPrint(gpa, "s{d}", .{index});
            branch_names[index] = branch_name;
            branch_name_count += 1;
            const path_name = try std.fmt.allocPrint(gpa, "{s}/leaf", .{branch_name});
            path_names[index] = path_name;
            path_name_count += 1;
            const branch_identity: u32 = @intCast(100 + index);
            try backend.setChild(gpa, 1, branch_name, branch_identity);
            try backend.setChild(gpa, branch_identity, "leaf", @intCast(1_000 + index));
            const leaf = try graph.addPath(gpa, .posix, 0, path_name);
            try graph.addReaction(gpa, leaf, @intCast(index));
        }
        try std.testing.expect(backend.comparison_counters.basename_hashes > 0);
        try std.testing.expect(backend.comparison_counters.basename_probes > 0);
        try std.testing.expect(
            backend.comparison_counters.basename_hashes <= sibling_count * 8,
        );
        try std.testing.expect(
            backend.comparison_counters.basename_probes <= sibling_count * 8,
        );
        try std.testing.expect(
            backend.comparison_counters.basename_eqls <= sibling_count * 8,
        );
        backend.clearComparisonCounters();
        try graph.resolveAll(gpa);
        try std.testing.expectEqual(@as(usize, 129), backend.open_count);
        try std.testing.expectEqual(@as(usize, 129), graph.resourceCount());
        try std.testing.expect(backend.comparison_counters.identity_hashes > 0);
        try std.testing.expect(backend.comparison_counters.identity_probes > 0);
        try std.testing.expect(
            backend.comparison_counters.identity_hashes <= 129 * 8,
        );
        try std.testing.expect(
            backend.comparison_counters.identity_probes <= 129 * 8,
        );
        try std.testing.expect(
            backend.comparison_counters.identity_eqls <= 129 * 8,
        );

        backend.clearComparisonCounters();
        const changed_leaf = graph.findPath(.posix, 0, path_names[42]).?;
        try std.testing.expect(backend.comparison_counters.basename_hashes > 0);
        try std.testing.expect(backend.comparison_counters.basename_probes > 0);
        try std.testing.expect(backend.comparison_counters.basename_hashes <= 8);
        try std.testing.expect(backend.comparison_counters.basename_eqls <= 8);
        try std.testing.expect(backend.comparison_counters.basename_probes <= 8);
        const root_node = graph.pathAncestor(changed_leaf, 2);
        backend.clearInvalidatedReactions();
        backend.clearComparisonCounters();
        const close_count_before_same_identity = backend.closed_resource_count;
        const resource_count_before_same_identity = graph.resourceCount();
        graph.noteChildChanged(root_node, branch_names[42]);
        try std.testing.expect(backend.comparison_counters.basename_hashes > 0);
        try std.testing.expect(backend.comparison_counters.basename_probes > 0);
        try std.testing.expect(backend.comparison_counters.basename_hashes <= 8);
        try std.testing.expect(backend.comparison_counters.basename_eqls <= 8);
        try std.testing.expect(backend.comparison_counters.basename_probes <= 8);
        backend.clearComparisonCounters();
        try graph.repairPending(gpa);
        try std.testing.expect(backend.comparison_counters.identity_hashes > 0);
        try std.testing.expect(backend.comparison_counters.identity_probes > 0);
        try std.testing.expect(backend.comparison_counters.identity_hashes <= 8);
        try std.testing.expect(backend.comparison_counters.identity_probes <= 8);
        try std.testing.expect(backend.comparison_counters.identity_eqls <= 8);
        try std.testing.expectEqual(@as(usize, 130), backend.open_count);
        try std.testing.expectEqual(@as(usize, 1), graph.lastRepairExaminedNodeCount());
        try std.testing.expectEqual(
            close_count_before_same_identity,
            backend.closed_resource_count,
        );
        try std.testing.expectEqual(resource_count_before_same_identity, graph.resourceCount());
        try std.testing.expect(graph.nodeHasLiveGuard(graph.pathAncestor(changed_leaf, 1)));
        try std.testing.expect(graph.nodeHasLiveGuard(changed_leaf));
        try std.testing.expectEqual(@as(usize, 0), backend.invalidated_reaction_count);

        try backend.setChild(gpa, 1, branch_names[42], 5_000);
        try backend.setChild(gpa, 5_000, "leaf", 5_001);
        backend.clearComparisonCounters();
        graph.noteChildChanged(root_node, branch_names[42]);
        try std.testing.expect(backend.comparison_counters.basename_hashes > 0);
        try std.testing.expect(backend.comparison_counters.basename_probes > 0);
        try std.testing.expect(backend.comparison_counters.basename_hashes <= 8);
        try std.testing.expect(backend.comparison_counters.basename_probes <= 8);
        try std.testing.expect(backend.comparison_counters.basename_eqls <= 8);
        backend.clearComparisonCounters();
        try graph.repairPending(gpa);
        try std.testing.expect(backend.comparison_counters.identity_hashes > 0);
        try std.testing.expect(backend.comparison_counters.identity_probes > 0);
        try std.testing.expect(backend.comparison_counters.identity_hashes <= 16);
        try std.testing.expect(backend.comparison_counters.identity_probes <= 16);
        try std.testing.expect(backend.comparison_counters.identity_eqls <= 16);
        try std.testing.expectEqual(@as(usize, 132), backend.open_count);
        try std.testing.expectEqual(@as(usize, 2), graph.lastRepairExaminedNodeCount());
        try std.testing.expectEqual(@as(?u32, 5_001), graph.nodeIdentity(changed_leaf));
        try std.testing.expect(backend.wasReactionInvalidated(42));
        for (0..sibling_count) |index| {
            if (index == 42) continue;
            try std.testing.expect(!backend.wasReactionInvalidated(@intCast(index)));
        }

        graph.deinit(gpa);
        graph_live = false;
        try std.testing.expectEqual(@as(usize, 131), backend.closed_resource_count);
    } else {
        return error.WatchDirectoryGraphUnavailable;
    }
}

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
        var identity_repair_needed = false;
        inline for (.{ "DELETE_SELF", "MOVE_SELF" }) |mask_field| {
            var self_mask: Mask = .{};
            @field(self_mask, mask_field) = true;
            identity_repair_needed = false;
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
        }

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

test "Build.Watch Linux identity repair gate is pending-only" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (comptime @hasDecl(Watch, "LinuxIdentityRepairState") and
        @hasDecl(Os, "DirectoryState") and
        @hasField(Os, "identity_repair_state"))
    {
        const RepairState = @field(Watch, "LinuxIdentityRepairState");
        try std.testing.expect(@FieldType(Os, "identity_repair_state") == RepairState);
        try std.testing.expect(!@hasField(Os.DirectoryState, "identity_repair_needed"));
        var state: RepairState = .{};
        try std.testing.expect(!state.hasPending());
        try std.testing.expect(!state.take());
        state.schedule();
        state.schedule();
        try std.testing.expect(state.hasPending());
        try std.testing.expect(state.take());
        try std.testing.expect(!state.hasPending());
        try std.testing.expect(!state.take());
    } else {
        return error.WatchLinuxPendingRepairGateUnavailable;
    }
}

test "Build.Watch Linux derives handles and marks from one owned directory fd" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (comptime !@hasDecl(Watch, "linuxCreateFanotifyFd") or
        !@hasDecl(Os, "openDirectoryMarkWithHook") or
        !@hasDecl(Os, "removeDirectoryMark") or
        !@hasDecl(Watch, "FanotifyBatchIterator"))
    {
        return error.WatchLinuxFdOwnedMarkUnavailable;
    }

    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "watched", .default_dir);
    var watched_dir = try tmp.dir.openDir(io, "watched", .{});
    defer watched_dir.close(io);

    const baseline_fd_count = linuxOpenFdCount(io) catch return error.SkipZigTest;
    const createFanotifyFd = @field(Watch, "linuxCreateFanotifyFd");
    const fan_fd = createFanotifyFd() catch |err| switch (err) {
        error.PermissionDenied, error.UnsupportedFlags => return error.SkipZigTest,
        else => return err,
    };
    var fan_fd_live = true;
    defer if (fan_fd_live) Io.Threaded.closeFd(fan_fd);
    const watch_path: Cache.Path = .{
        .root_dir = .{
            .path = "",
            .handle = tmp.dir,
        },
        .sub_path = "watched",
    };
    const SwapContext = struct {
        dir: Io.Dir,
        io: Io,
        called: bool = false,

        fn afterOpen(context: *@This()) !void {
            try context.dir.rename("watched", context.dir, "renamed", context.io);
            try context.dir.createDir(context.io, "watched", .default_dir);
            context.called = true;
        }
    };
    var swap_context: SwapContext = .{ .dir = tmp.dir, .io = io };
    var mark = Os.openDirectoryMarkWithHook(
        gpa,
        watch_path,
        fan_fd,
        &swap_context,
    ) catch |err| switch (err) {
        error.OperationUnsupported,
        error.NotAssociatedWithFileSystem,
        error.PermissionDenied,
        => return error.SkipZigTest,
        else => return err,
    };
    var mark_live = true;
    defer if (mark_live) mark.deinit(gpa);
    try std.testing.expect(swap_context.called);

    var poll_fds = [_]std.posix.pollfd{.{
        .fd = fan_fd,
        .events = std.posix.POLL.IN,
        .revents = 0,
    }};
    var event_buffer: [4_352]u8 = undefined;
    var first_file = try watched_dir.createFile(io, "first.zig", .{});
    first_file.close(io);
    const Iterator = @field(Watch, "FanotifyBatchIterator");
    var found_child_event = false;
    for (0..10) |_| {
        poll_fds[0].revents = 0;
        if (try std.posix.poll(&poll_fds, 500) == 0) continue;
        const event_len = try std.posix.read(fan_fd, &event_buffer);
        var iterator = Iterator.init(event_buffer[0..event_len]);
        while (iterator.next()) |event| switch (event) {
            .named => |named| {
                if (!std.mem.eql(u8, named.record.file_name, "first.zig")) continue;
                try std.testing.expect(named.mask.CREATE);
                const event_handle: Os.DirectoryHandle = .{
                    .mount_id = mark.directory_handle.mount_id,
                    .file_handle = .{ .handle = named.record.file_handle },
                };
                try std.testing.expect(Os.DirectoryHandle.Adapter.eql(
                    .{},
                    mark.directory_handle,
                    event_handle,
                    0,
                ));
                found_child_event = true;
            },
            .fallback => {},
        };
        if (found_child_event) break;
    }
    try std.testing.expect(found_child_event);

    try Os.removeDirectoryMark(fan_fd, &mark);
    mark.deinit(gpa);
    mark_live = false;
    while (std.posix.read(fan_fd, &event_buffer)) |_| {} else |err| switch (err) {
        error.WouldBlock => {},
        else => return err,
    }
    var second_file = try watched_dir.createFile(io, "second.zig", .{});
    second_file.close(io);
    poll_fds[0].revents = 0;
    try std.testing.expectEqual(@as(usize, 0), try std.posix.poll(&poll_fds, 50));

    Io.Threaded.closeFd(fan_fd);
    fan_fd_live = false;
    try std.testing.expectEqual(baseline_fd_count, try linuxOpenFdCount(io));
}

test "Build.Watch Linux directory replacement rearms the replacement identity" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (comptime !std.meta.hasFn(Watch, "repair") or !std.meta.hasFn(Watch, "deinit")) {
        return error.WatchLinuxReplacementRearmUnavailable;
    }

    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "watched", .default_dir);
    {
        var watched_dir = try tmp.dir.openDir(io, "watched", .{});
        defer watched_dir.close(io);
        var original_file = try watched_dir.createFile(io, "input.zig", .{});
        original_file.close(io);
    }
    const baseline_fd_count = linuxOpenFdCount(io) catch return error.SkipZigTest;

    {
        const watch_path: Cache.Path = .{
            .root_dir = .{
                .path = "",
                .handle = tmp.dir,
            },
            .sub_path = "watched",
        };
        var test_step = try WatchTestStep.init(gpa, watch_path, "input.zig");
        defer test_step.deinit(gpa);
        var watch = try Watch.init("");
        defer watch.deinit(gpa);
        watch.update(gpa, io, &.{&test_step.step}) catch |err| switch (err) {
            error.PermissionDenied, error.OperationUnsupported => return error.SkipZigTest,
            else => return err,
        };

        try tmp.dir.rename("watched", tmp.dir, "old-watched", io);
        try tmp.dir.createDir(io, "watched", .default_dir);
        var replacement_dir = try tmp.dir.openDir(io, "watched", .{});
        defer replacement_dir.close(io);
        var replacement_file = try replacement_dir.createFile(io, "input.zig", .{ .read = true });
        defer replacement_file.close(io);
        const replacement_permissions = (try replacement_file.stat(io)).permissions;
        defer replacement_file.setPermissions(io, replacement_permissions) catch {};
        var old_dir = try tmp.dir.openDir(io, "old-watched", .{});
        defer old_dir.close(io);
        var old_file = try old_dir.openFile(io, "input.zig", .{ .mode = .read_write });
        defer old_file.close(io);
        const old_permissions = (try old_file.stat(io)).permissions;
        defer old_file.setPermissions(io, old_permissions) catch {};

        try std.testing.expectEqual(WaitResult.dirty, try watch.wait(gpa, io, .{ .ms = 5_000 }));
        try watch.repair(gpa, io, &.{&test_step.step});
        test_step.step.state = .success;
        try std.testing.expectEqual(WaitResult.timeout, try watch.wait(gpa, io, .{ .ms = 100 }));

        try old_file.setPermissions(io, old_permissions.setReadOnly(true));
        try std.testing.expectEqual(WaitResult.timeout, try watch.wait(gpa, io, .{ .ms = 100 }));
        try std.testing.expectEqual(Step.State.success, test_step.step.state);

        try replacement_file.setPermissions(io, replacement_permissions.setReadOnly(true));
        try std.testing.expectEqual(WaitResult.dirty, try watch.wait(gpa, io, .{ .ms = 5_000 }));
        try std.testing.expectEqual(Step.State.precheck_done, test_step.step.state);
    }
    try std.testing.expectEqual(baseline_fd_count, try linuxOpenFdCount(io));
}

test "Build.Watch Linux removes renamed marks before discarding bookkeeping" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (comptime !std.meta.hasFn(Watch, "deinit")) {
        return error.WatchLinuxRenamedMarkRemovalUnavailable;
    }

    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    inline for (.{ "first", "second" }) |directory_name| {
        try tmp.dir.createDir(io, directory_name, .default_dir);
        var directory = try tmp.dir.openDir(io, directory_name, .{});
        errdefer directory.close(io);
        var file = try directory.createFile(io, "input.zig", .{});
        file.close(io);
        directory.close(io);
    }

    const baseline_fd_count = linuxOpenFdCount(io) catch return error.SkipZigTest;
    {
        const first_path: Cache.Path = .{
            .root_dir = .{ .path = "", .handle = tmp.dir },
            .sub_path = "first",
        };
        const second_path: Cache.Path = .{
            .root_dir = .{ .path = "", .handle = tmp.dir },
            .sub_path = "second",
        };
        var first_step = try WatchTestStep.init(gpa, first_path, "input.zig");
        defer first_step.deinit(gpa);
        var second_step = try WatchTestStep.init(gpa, second_path, "input.zig");
        defer second_step.deinit(gpa);

        var watch = try Watch.init("");
        defer watch.deinit(gpa);
        watch.update(gpa, io, &.{ &first_step.step, &second_step.step }) catch |err| switch (err) {
            error.PermissionDenied, error.OperationUnsupported => return error.SkipZigTest,
            else => return err,
        };

        try tmp.dir.rename("first", tmp.dir, "moved-first", io);
        try std.testing.expectEqual(WaitResult.dirty, try watch.wait(gpa, io, .{ .ms = 5_000 }));
        first_step.step.state = .success;
        second_step.step.state = .success;
        try watch.update(gpa, io, &.{&second_step.step});

        var moved_dir = try tmp.dir.openDir(io, "moved-first", .{});
        defer moved_dir.close(io);
        var moved_file = try moved_dir.openFile(io, "input.zig", .{ .mode = .read_write });
        defer moved_file.close(io);
        const original_permissions = (try moved_file.stat(io)).permissions;
        defer moved_file.setPermissions(io, original_permissions) catch {};
        try moved_file.setPermissions(io, original_permissions.setReadOnly(true));
        try std.testing.expectEqual(WaitResult.timeout, try watch.wait(gpa, io, .{ .ms = 100 }));

        var second_dir = try tmp.dir.openDir(io, "second", .{});
        defer second_dir.close(io);
        var second_file_live = try second_dir.openFile(io, "input.zig", .{ .mode = .read_write });
        defer second_file_live.close(io);
        const second_permissions = (try second_file_live.stat(io)).permissions;
        defer second_file_live.setPermissions(io, second_permissions) catch {};
        try second_file_live.setPermissions(io, second_permissions.setReadOnly(true));
        try std.testing.expectEqual(WaitResult.dirty, try watch.wait(gpa, io, .{ .ms = 5_000 }));
        try std.testing.expectEqual(Step.State.precheck_done, second_step.step.state);
    }
    try std.testing.expectEqual(baseline_fd_count, try linuxOpenFdCount(io));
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
    watch.os.identity_repair_state.schedule();
    try std.testing.expect(watch.os.identity_repair_state.hasPending());

    try @field(Watch, "repair")(&watch, gpa, io, &steps);
    try std.testing.expect(!watch.os.identity_repair_state.hasPending());
    try std.testing.expectEqual(Step.State.precheck_done, first_step.step.state);
    try std.testing.expectEqual(Step.State.precheck_done, second_step.step.state);
}
