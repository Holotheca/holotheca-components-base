// SPDX-License-Identifier: Apache-2.0
//
// Reader and validator for the component repository's single build manifest.
// The JSON file is the source of truth for C/Zig sources, include paths,
// compiler flags and the vendored zstd source set.  Build scripts call parse()
// after reading the file so malformed or ambiguous manifests fail before a
// compile or link step can reuse an old cache.
const std = @import("std");

pub const max_bytes: usize = 1024 * 1024;

pub const Platform = struct {
    sources: []const []const u8 = &.{},
    zstd_sources: []const []const u8 = &.{},
    include_paths: []const []const u8 = &.{},
    flags: []const []const u8 = &.{},
};

pub const Manifest = struct {
    schema: i64,
    sources: []const []const u8,
    zstd_root: []const u8,
    zstd_sources: []const []const u8,
    include_paths: []const []const u8,
    flags: []const []const u8,
    zig_objects: []const []const u8,
    platforms: std.StringHashMap(Platform),

    /// Select the target-specific additions.  "default" is used when the
    /// target has no dedicated entry; additions are appended to the base lists.
    pub fn platformFor(self: *const Manifest, os_tag: std.Target.Os.Tag) Platform {
        return self.platforms.get(@tagName(os_tag)) orelse
            self.platforms.get("default") orelse
            Platform{};
    }
};

const top_keys = [_][]const u8{
    "schema", "sources", "zstd", "include_paths", "flags", "zig_objects", "platforms",
};
const platform_keys = [_][]const u8{ "sources", "zstd_sources", "include_paths", "flags" };

fn onlyKeys(obj: std.json.ObjectMap, allowed: []const []const u8) !void {
    var it = obj.iterator();
    while (it.next()) |entry| {
        var found = false;
        for (allowed) |key| {
            if (std.mem.eql(u8, entry.key_ptr.*, key)) {
                found = true;
                break;
            }
        }
        if (!found) return error.UnknownManifestField;
    }
}

fn relativePath(text: []const u8) !void {
    if (text.len == 0 or std.fs.path.isAbsolute(text)) return error.InvalidManifestPath;
    if (std.mem.indexOfScalar(u8, text, '\\') != null) return error.InvalidManifestPath;
    var parts = std.mem.splitScalar(u8, text, '/');
    while (parts.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..")) {
            return error.InvalidManifestPath;
        }
    }
}

fn stringArray(
    allocator: std.mem.Allocator,
    value: std.json.Value,
    what: []const u8,
    seen: *std.StringHashMap(void),
    paths: bool,
) ![]const []const u8 {
    if (value != .array) return error.InvalidManifestField;
    var out = std.ArrayList([]const u8).empty;
    for (value.array.items) |item| {
        if (item != .string or item.string.len == 0) return error.InvalidManifestField;
        const text = item.string;
        if (paths) try relativePath(text);
        const prior = try seen.getOrPut(text);
        if (prior.found_existing) return error.DuplicateEntry;
        try out.append(allocator, text);
    }
    _ = what;
    return out.toOwnedSlice(allocator);
}

fn optionalArray(
    allocator: std.mem.Allocator,
    obj: std.json.ObjectMap,
    key: []const u8,
    seen: *std.StringHashMap(void),
    paths: bool,
) ![]const []const u8 {
    const value = obj.get(key) orelse return &.{};
    return stringArray(allocator, value, key, seen, paths);
}

pub fn parse(allocator: std.mem.Allocator, bytes: []const u8) !Manifest {
    const root = try std.json.parseFromSliceLeaky(std.json.Value, allocator, bytes, .{});
    if (root != .object) return error.InvalidManifest;
    try onlyKeys(root.object, &top_keys);

    const schema_value = root.object.get("schema") orelse return error.InvalidManifestField;
    if (schema_value != .integer or schema_value.integer != 1) return error.UnsupportedManifestSchema;
    const sources_value = root.object.get("sources") orelse return error.InvalidManifestField;
    const zstd_value = root.object.get("zstd") orelse return error.InvalidManifestField;
    if (zstd_value != .object) return error.InvalidManifestField;
    try onlyKeys(zstd_value.object, &.{ "root", "sources" });
    const zstd_root_value = zstd_value.object.get("root") orelse return error.InvalidManifestField;
    if (zstd_root_value != .string) return error.InvalidManifestField;
    try relativePath(zstd_root_value.string);
    const zstd_sources_value = zstd_value.object.get("sources") orelse return error.InvalidManifestField;
    const includes_value = root.object.get("include_paths") orelse return error.InvalidManifestField;
    const flags_value = root.object.get("flags") orelse return error.InvalidManifestField;
    const zig_value = root.object.get("zig_objects") orelse return error.InvalidManifestField;
    const platforms_value = root.object.get("platforms") orelse return error.InvalidManifestField;
    if (platforms_value != .object) return error.InvalidManifestField;

    var seen_sources = std.StringHashMap(void).init(allocator);
    var seen_zstd = std.StringHashMap(void).init(allocator);
    var seen_includes = std.StringHashMap(void).init(allocator);
    var seen_flags = std.StringHashMap(void).init(allocator);
    var seen_zig = std.StringHashMap(void).init(allocator);
    var seen_platform_names = std.StringHashMap(void).init(allocator);

    const sources = try stringArray(allocator, sources_value, "sources", &seen_sources, true);
    const zstd_sources = try stringArray(allocator, zstd_sources_value, "zstd.sources", &seen_zstd, true);
    const include_paths = try stringArray(allocator, includes_value, "include_paths", &seen_includes, true);
    const flags = try stringArray(allocator, flags_value, "flags", &seen_flags, false);
    const zig_objects = try stringArray(allocator, zig_value, "zig_objects", &seen_zig, true);
    if (sources.len == 0 or zstd_sources.len == 0 or zig_objects.len == 0) {
        return error.EmptyRequiredList;
    }

    var platforms = std.StringHashMap(Platform).init(allocator);
    var it = platforms_value.object.iterator();
    while (it.next()) |entry| {
        const name = entry.key_ptr.*;
        if (name.len == 0) return error.InvalidManifestField;
        const prior_name = try seen_platform_names.getOrPut(name);
        if (prior_name.found_existing) return error.DuplicateEntry;
        const pv = entry.value_ptr.*;
        if (pv != .object) return error.InvalidManifestField;
        try onlyKeys(pv.object, &platform_keys);
        // Platform additions share the validation sets with the base lists:
        // listing a translation unit twice, even on only one platform, is
        // ambiguous and must fail instead of silently compiling it twice.
        const platform = Platform{
            .sources = try optionalArray(allocator, pv.object, "sources", &seen_sources, true),
            .zstd_sources = try optionalArray(allocator, pv.object, "zstd_sources", &seen_zstd, true),
            .include_paths = try optionalArray(allocator, pv.object, "include_paths", &seen_includes, true),
            .flags = try optionalArray(allocator, pv.object, "flags", &seen_flags, false),
        };
        try platforms.put(name, platform);
    }
    if (!platforms.contains("default")) return error.MissingDefaultPlatform;

    return .{
        .schema = schema_value.integer,
        .sources = sources,
        .zstd_root = zstd_root_value.string,
        .zstd_sources = zstd_sources,
        .include_paths = include_paths,
        .flags = flags,
        .zig_objects = zig_objects,
        .platforms = platforms,
    };
}
