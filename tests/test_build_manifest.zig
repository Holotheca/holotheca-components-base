// SPDX-License-Identifier: Apache-2.0
//
// The component build manifest has one job at configure time: fail loudly on
// an ambiguous copy instead of silently compiling or linking a stale set.
const std = @import("std");
const bm = @import("build_manifest");

fn readManifest(allocator: std.mem.Allocator) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(std.testing.io, "build-manifest.json", allocator, .limited(bm.max_bytes));
}

fn replaceOnce(allocator: std.mem.Allocator, input: []const u8, needle: []const u8, replacement: []const u8) ![]u8 {
    const at = std.mem.indexOf(u8, input, needle) orelse return error.TestNeedleMissing;
    return std.fmt.allocPrint(allocator, "{s}{s}{s}", .{ input[0..at], replacement, input[at + needle.len ..] });
}

fn expectParseError(allocator: std.mem.Allocator, text: []const u8, expected: anyerror) !void {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    try std.testing.expectError(expected, bm.parse(arena.allocator(), text));
}

test "real manifest lists each input once and selects empty additions" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const bytes = try readManifest(a);
    const manifest = try bm.parse(a, bytes);
    try std.testing.expectEqual(@as(i64, 1), manifest.schema);
    // The manifest is additive: module-split cards append their new
    // translation units to this list without editing the reader.
    try std.testing.expect(manifest.sources.len >= 20);
    try std.testing.expectEqual(@as(usize, 25), manifest.zstd_sources.len);
    try std.testing.expectEqualStrings("vendor/zstd", manifest.zstd_root);
    try std.testing.expectEqual(@as(usize, 3), manifest.include_paths.len);
    try std.testing.expectEqual(@as(usize, 2), manifest.flags.len);
    try std.testing.expectEqual(@as(usize, 1), manifest.zig_objects.len);
    try std.testing.expectEqualStrings("src/ed25519.zig", manifest.zig_objects[0]);
    try std.testing.expectEqual(@as(usize, 4), manifest.platforms.count());
    const windows = manifest.platformFor(.windows);
    try std.testing.expectEqual(@as(usize, 0), windows.sources.len);
    try std.testing.expectEqual(@as(usize, 0), windows.zstd_sources.len);
    try std.testing.expectEqual(@as(usize, 0), windows.include_paths.len);
    try std.testing.expectEqual(@as(usize, 0), windows.flags.len);
}

test "a copied manifest with a duplicated component source is rejected" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const bytes = try readManifest(a);
    const at = std.mem.indexOf(u8, bytes, "\"src/json.c\"").?;
    const duplicate = try std.fmt.allocPrint(a, "{s}\"src/json.c\", {s}", .{ bytes[0..at], bytes[at..] });
    try expectParseError(std.testing.allocator, duplicate, error.DuplicateEntry);
}

test "duplicate zstd, include, flag and platform additions are rejected" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const bytes = try readManifest(a);

    const zstd = try replaceOnce(a, bytes, "\"lib/common/debug.c\"", "\"lib/common/debug.c\", \"lib/common/debug.c\"");
    try expectParseError(std.testing.allocator, zstd, error.DuplicateEntry);

    const includes = try replaceOnce(a, bytes, "\"vendor/zstd/lib/common\"", "\"vendor/zstd/lib/common\", \"vendor/zstd/lib/common\"");
    try expectParseError(std.testing.allocator, includes, error.DuplicateEntry);

    const flags = try replaceOnce(a, bytes, "\"-std=c99\"", "\"-std=c99\", \"-std=c99\"");
    try expectParseError(std.testing.allocator, flags, error.DuplicateEntry);

    const windows_base =
        \\"windows": {
        \\      "sources": [], "zstd_sources": [], "include_paths": [], "flags": []
        \\    }
    ;
    const windows_dup_text =
        \\"windows": {
        \\      "sources": ["src/json.c"], "zstd_sources": [], "include_paths": [], "flags": []
        \\    }
    ;
    const windows_dup = try replaceOnce(a, bytes, windows_base, windows_dup_text);
    try expectParseError(std.testing.allocator, windows_dup, error.DuplicateEntry);
}

test "platform-specific additions are selected for their target" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const bytes = try readManifest(a);
    const windows_base =
        \\"windows": {
        \\      "sources": [], "zstd_sources": [], "include_paths": [], "flags": []
        \\    }
    ;
    const windows_probe_text =
        \\"windows": {
        \\      "sources": ["src/windows_probe.c"], "zstd_sources": [], "include_paths": [], "flags": ["-DPROBE=1"]
        \\    }
    ;
    const probe = try replaceOnce(a, bytes, windows_base, windows_probe_text);
    const manifest = try bm.parse(a, probe);
    const windows = manifest.platformFor(.windows);
    try std.testing.expectEqual(@as(usize, 1), windows.sources.len);
    try std.testing.expectEqualStrings("src/windows_probe.c", windows.sources[0]);
    try std.testing.expectEqualStrings("-DPROBE=1", windows.flags[0]);
    const linux = manifest.platformFor(.linux);
    try std.testing.expectEqual(@as(usize, 0), linux.sources.len);
}

test "invalid schema, fields, paths and missing default fail" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const bytes = try readManifest(a);

    const schema = try replaceOnce(a, bytes, "\"schema\": 1,", "\"schema\": 2,");
    try expectParseError(std.testing.allocator, schema, error.UnsupportedManifestSchema);
    const extra = try replaceOnce(a, bytes, "\"schema\": 1,", "\"schema\": 1, \"unexpected\": 0,");
    try expectParseError(std.testing.allocator, extra, error.UnknownManifestField);
    const escape = try replaceOnce(a, bytes, "\"src/json.c\"", "\"../src/json.c\"");
    try expectParseError(std.testing.allocator, escape, error.InvalidManifestPath);
    const no_default = try replaceOnce(a, bytes, "\"default\"", "\"other\"");
    try expectParseError(std.testing.allocator, no_default, error.MissingDefaultPlatform);
    try expectParseError(std.testing.allocator, "{not-json", error.SyntaxError);
}
