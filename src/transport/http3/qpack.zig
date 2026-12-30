const std = @import("std");
const types = @import("../quic/types.zig");
const huffman = @import("huffman.zig");

pub const Error = types.Error || error{ DecodedSizeTooLarge, DynamicReference };

pub const Header = struct {
    name: []const u8,
    value: []const u8,
};

const static_table = [_]Header{
    .{ .name = ":authority", .value = "" },
    .{ .name = ":path", .value = "/" },
    .{ .name = "age", .value = "0" },
    .{ .name = "content-disposition", .value = "" },
    .{ .name = "content-length", .value = "0" },
    .{ .name = "cookie", .value = "" },
    .{ .name = "date", .value = "" },
    .{ .name = "etag", .value = "" },
    .{ .name = "if-modified-since", .value = "" },
    .{ .name = "if-none-match", .value = "" },
    .{ .name = "last-modified", .value = "" },
    .{ .name = "link", .value = "" },
    .{ .name = "location", .value = "" },
    .{ .name = "referer", .value = "" },
    .{ .name = "set-cookie", .value = "" },
    .{ .name = ":method", .value = "CONNECT" },
    .{ .name = ":method", .value = "DELETE" },
    .{ .name = ":method", .value = "GET" },
    .{ .name = ":method", .value = "HEAD" },
    .{ .name = ":method", .value = "OPTIONS" },
    .{ .name = ":method", .value = "POST" },
    .{ .name = ":method", .value = "PUT" },
    .{ .name = ":scheme", .value = "http" },
    .{ .name = ":scheme", .value = "https" },
    .{ .name = ":status", .value = "103" },
    .{ .name = ":status", .value = "200" },
    .{ .name = ":status", .value = "304" },
    .{ .name = ":status", .value = "404" },
    .{ .name = ":status", .value = "503" },
    .{ .name = "accept", .value = "*/*" },
    .{ .name = "accept", .value = "application/dns-message" },
    .{ .name = "accept-encoding", .value = "gzip, deflate, br" },
    .{ .name = "accept-ranges", .value = "bytes" },
    .{ .name = "access-control-allow-headers", .value = "cache-control" },
    .{ .name = "access-control-allow-headers", .value = "content-type" },
    .{ .name = "access-control-allow-origin", .value = "*" },
    .{ .name = "cache-control", .value = "max-age=0" },
    .{ .name = "cache-control", .value = "max-age=2592000" },
    .{ .name = "cache-control", .value = "max-age=604800" },
    .{ .name = "cache-control", .value = "no-cache" },
    .{ .name = "cache-control", .value = "no-store" },
    .{ .name = "cache-control", .value = "public, max-age=31536000" },
    .{ .name = "content-encoding", .value = "br" },
    .{ .name = "content-encoding", .value = "gzip" },
    .{ .name = "content-type", .value = "application/dns-message" },
    .{ .name = "content-type", .value = "application/javascript" },
    .{ .name = "content-type", .value = "application/json" },
    .{ .name = "content-type", .value = "application/x-www-form-urlencoded" },
    .{ .name = "content-type", .value = "image/gif" },
    .{ .name = "content-type", .value = "image/jpeg" },
    .{ .name = "content-type", .value = "image/png" },
    .{ .name = "content-type", .value = "text/css" },
    .{ .name = "content-type", .value = "text/html; charset=utf-8" },
    .{ .name = "content-type", .value = "text/plain" },
    .{ .name = "content-type", .value = "text/plain;charset=utf-8" },
    .{ .name = "range", .value = "bytes=0-" },
    .{ .name = "strict-transport-security", .value = "max-age=31536000" },
    .{ .name = "strict-transport-security", .value = "max-age=31536000; includesubdomains" },
    .{ .name = "strict-transport-security", .value = "max-age=31536000; includesubdomains; preload" },
    .{ .name = "vary", .value = "accept-encoding" },
    .{ .name = "vary", .value = "origin" },
    .{ .name = "x-content-type-options", .value = "nosniff" },
    .{ .name = "x-xss-protection", .value = "1; mode=block" },
    .{ .name = ":status", .value = "100" },
    .{ .name = ":status", .value = "204" },
    .{ .name = ":status", .value = "206" },
    .{ .name = ":status", .value = "302" },
    .{ .name = ":status", .value = "400" },
    .{ .name = ":status", .value = "403" },
    .{ .name = ":status", .value = "421" },
    .{ .name = ":status", .value = "425" },
    .{ .name = ":status", .value = "500" },
    .{ .name = "accept-language", .value = "" },
    .{ .name = "access-control-allow-credentials", .value = "FALSE" },
    .{ .name = "access-control-allow-credentials", .value = "TRUE" },
    .{ .name = "access-control-allow-headers", .value = "*" },
    .{ .name = "access-control-allow-methods", .value = "get" },
    .{ .name = "access-control-allow-methods", .value = "get, post, options" },
    .{ .name = "access-control-allow-methods", .value = "options" },
    .{ .name = "access-control-expose-headers", .value = "content-length" },
    .{ .name = "access-control-request-headers", .value = "content-type" },
    .{ .name = "access-control-request-method", .value = "get" },
    .{ .name = "access-control-request-method", .value = "post" },
    .{ .name = "alt-svc", .value = "clear" },
    .{ .name = "authorization", .value = "" },
    .{ .name = "content-security-policy", .value = "script-src 'none'; object-src 'none'; base-uri 'none'" },
    .{ .name = "early-data", .value = "1" },
    .{ .name = "expect-ct", .value = "" },
    .{ .name = "forwarded", .value = "" },
    .{ .name = "if-range", .value = "" },
    .{ .name = "origin", .value = "" },
    .{ .name = "purpose", .value = "prefetch" },
    .{ .name = "server", .value = "" },
    .{ .name = "timing-allow-origin", .value = "*" },
    .{ .name = "upgrade-insecure-requests", .value = "1" },
    .{ .name = "user-agent", .value = "" },
    .{ .name = "x-forwarded-for", .value = "" },
    .{ .name = "x-frame-options", .value = "deny" },
    .{ .name = "x-frame-options", .value = "sameorigin" },
};

const max_qpack_int: u128 = (@as(u128, 1) << 62) - 1;

pub fn staticEntry(index: usize) ?Header {
    if (index >= static_table.len) return null;
    return static_table[index];
}

fn prefixMax(prefix_bits: u4) types.Error!u64 {
    if (prefix_bits == 0 or prefix_bits > 8) return error.FrameEncodingError;
    return (@as(u64, 1) << @intCast(prefix_bits)) - 1;
}

pub fn decodePrefixedInt(bytes: []const u8, pos: *usize, prefix_bits: u4) types.Error!u64 {
    const max_prefix = try prefixMax(prefix_bits);
    if (pos.* >= bytes.len) return error.Truncated;
    const first = bytes[pos.*];
    const low: u64 = if (prefix_bits == 8) first else first & @as(u8, @intCast(max_prefix));
    if (low < max_prefix) {
        pos.* += 1;
        return low;
    }
    var i = pos.* + 1;
    var value: u128 = max_prefix;
    var shift: u7 = 0;
    var count: usize = 0;
    var last: u8 = 0;
    while (true) {
        if (i >= bytes.len) return error.Truncated;
        const byte = bytes[i];
        i += 1;
        count += 1;
        if (shift > 63) return error.InvalidFrame;
        value += @as(u128, byte & 0x7f) << @intCast(shift);
        if (value > max_qpack_int) return error.InvalidFrame;
        last = byte;
        if ((byte & 0x80) == 0) break;
        shift += 7;
        if (shift > 63) return error.InvalidFrame;
    }
    if (count > 1 and last == 0) return error.InvalidFrame;
    pos.* = i;
    return @intCast(value);
}

fn prefixedIntLen(value: u64, prefix_bits: u4) types.Error!usize {
    const max_prefix = try prefixMax(prefix_bits);
    if (value > max_qpack_int) return error.FrameEncodingError;
    if (value < max_prefix) return 1;
    var remaining = value - max_prefix;
    var len: usize = 2;
    while (remaining >= 0x80) {
        remaining >>= 7;
        len += 1;
    }
    return len;
}

fn encodePrefixedIntMasked(out: []u8, mask: u8, value: u64, prefix_bits: u4) types.Error!usize {
    const needed = try prefixedIntLen(value, prefix_bits);
    if (out.len < needed) return error.Truncated;
    const max_prefix = try prefixMax(prefix_bits);
    const low_max: u8 = @intCast(max_prefix);
    if ((mask & low_max) != 0) return error.FrameEncodingError;
    if (value < max_prefix) {
        out[0] = mask | @as(u8, @intCast(value));
        return 1;
    }
    out[0] = mask | low_max;
    var remaining = value - max_prefix;
    var i: usize = 1;
    while (remaining >= 0x80) {
        out[i] = @intCast((remaining & 0x7f) | 0x80);
        remaining >>= 7;
        i += 1;
    }
    out[i] = @intCast(remaining);
    return i + 1;
}

pub fn encodePrefixedInt(out: []u8, value: u64, prefix_bits: u4) types.Error!usize {
    return encodePrefixedIntMasked(out, 0, value, prefix_bits);
}

fn charge(total: *usize, amount: usize, max_bytes: usize) Error!void {
    if (total.* > max_bytes or amount > max_bytes - total.*) return error.DecodedSizeTooLarge;
    total.* += amount;
}

fn materializeString(
    arena: std.mem.Allocator,
    encoded: []const u8,
    is_huffman: bool,
    total: *usize,
    max_bytes: usize,
) Error![]const u8 {
    if (total.* > max_bytes) return error.DecodedSizeTooLarge;
    const remaining = max_bytes - total.*;
    if (!is_huffman) {
        if (encoded.len > remaining) return error.DecodedSizeTooLarge;
        const copy = arena.dupe(u8, encoded) catch return error.FrameEncodingError;
        total.* += encoded.len;
        return copy;
    }
    const max_out_u128: u128 = (@as(u128, encoded.len) * 8) / 5 + 1;
    const max_out: usize = std.math.cast(usize, max_out_u128) orelse return error.FrameEncodingError;
    if (max_out == 0 and encoded.len == 0) return &.{};
    const buf = arena.alloc(u8, max_out) catch return error.FrameEncodingError;
    const n = huffman.decode(encoded, buf) catch |err| switch (err) {
        error.Truncated => return error.InvalidFrame,
        else => return err,
    };
    if (n > remaining) return error.DecodedSizeTooLarge;
    total.* += n;
    return buf[0..n];
}

fn finishString(
    arena: std.mem.Allocator,
    block: []const u8,
    pos: *usize,
    len: u64,
    is_huffman: bool,
    total: *usize,
    max_bytes: usize,
) Error![]const u8 {
    const avail: u64 = @intCast(block.len - pos.*);
    if (len > avail) return error.Truncated;
    const n: usize = @intCast(len);
    const encoded = block[pos.* .. pos.* + n];
    pos.* += n;
    return materializeString(arena, encoded, is_huffman, total, max_bytes);
}

fn readValueString(
    arena: std.mem.Allocator,
    block: []const u8,
    pos: *usize,
    total: *usize,
    max_bytes: usize,
) Error![]const u8 {
    if (pos.* >= block.len) return error.Truncated;
    const is_huffman = (block[pos.*] & 0x80) != 0;
    const len = try decodePrefixedInt(block, pos, 7);
    return finishString(arena, block, pos, len, is_huffman, total, max_bytes);
}

fn validateHeader(prior: []const Header, header: Header) types.Error!void {
    if (header.name.len == 0) return error.InvalidFrame;
    if (header.name[0] != ':') return;
    for (prior) |entry| {
        if (entry.name.len > 0 and entry.name[0] == ':' and std.mem.eql(u8, entry.name, header.name)) {
            return error.InvalidFrame;
        }
    }
}

fn appendHeader(arena: std.mem.Allocator, headers: *std.ArrayList(Header), header: Header) Error!void {
    try validateHeader(headers.items, header);
    headers.append(arena, header) catch return error.FrameEncodingError;
}

pub fn decodeFieldSection(arena: std.mem.Allocator, block: []const u8, max_bytes: usize) Error![]Header {
    var pos: usize = 0;
    const required_insert_count = try decodePrefixedInt(block, &pos, 8);
    if (required_insert_count != 0) return error.DynamicReference;
    if (pos >= block.len) return error.Truncated;
    const negative_base = (block[pos] & 0x80) != 0;
    _ = try decodePrefixedInt(block, &pos, 7);
    if (negative_base) return error.DynamicReference;
    var headers: std.ArrayList(Header) = .empty;
    errdefer headers.deinit(arena);
    var total: usize = 0;
    while (pos < block.len) {
        const first = block[pos];
        if ((first & 0x80) != 0) {
            const is_static = (first & 0x40) != 0;
            const index = try decodePrefixedInt(block, &pos, 6);
            if (!is_static) return error.DynamicReference;
            const entry = lookupStatic(index) orelse return error.InvalidFrame;
            try charge(&total, 2, max_bytes);
            try charge(&total, entry.name.len, max_bytes);
            try charge(&total, entry.value.len, max_bytes);
            try appendHeader(arena, &headers, entry);
        } else if ((first & 0xc0) == 0x40) {
            const is_static = (first & 0x10) != 0;
            const name_index = try decodePrefixedInt(block, &pos, 4);
            if (!is_static) return error.DynamicReference;
            const entry = lookupStatic(name_index) orelse return error.InvalidFrame;
            try charge(&total, 2, max_bytes);
            try charge(&total, entry.name.len, max_bytes);
            const value = try readValueString(arena, block, &pos, &total, max_bytes);
            try appendHeader(arena, &headers, .{ .name = entry.name, .value = value });
        } else if ((first & 0xf0) == 0x10) {
            return error.DynamicReference;
        } else if ((first & 0xf0) == 0x00) {
            return error.DynamicReference;
        } else if ((first & 0xe0) == 0x20) {
            const is_huffman = (first & 0x08) != 0;
            const name_len = try decodePrefixedInt(block, &pos, 3);
            try charge(&total, 2, max_bytes);
            const name = try finishString(arena, block, &pos, name_len, is_huffman, &total, max_bytes);
            const value = try readValueString(arena, block, &pos, &total, max_bytes);
            try appendHeader(arena, &headers, .{ .name = name, .value = value });
        } else {
            return error.InvalidFrame;
        }
    }
    return headers.items;
}

fn lookupStatic(index: u64) ?Header {
    const index_usize = std.math.cast(usize, index) orelse return null;
    return staticEntry(index_usize);
}

fn findExact(header: Header) ?u64 {
    for (static_table, 0..) |entry, index| {
        if (std.mem.eql(u8, entry.name, header.name) and std.mem.eql(u8, entry.value, header.value)) {
            return @intCast(index);
        }
    }
    return null;
}

fn findName(name: []const u8) ?u64 {
    for (static_table, 0..) |entry, index| {
        if (std.mem.eql(u8, entry.name, name)) return @intCast(index);
    }
    return null;
}

fn writePlainString(out: []u8, pos: *usize, data: []const u8) types.Error!void {
    const len: u64 = std.math.cast(u64, data.len) orelse return error.FrameEncodingError;
    const n = try encodePrefixedIntMasked(out[pos.*..], 0, len, 7);
    pos.* += n;
    if (out.len - pos.* < data.len) return error.Truncated;
    @memcpy(out[pos.* .. pos.* + data.len], data);
    pos.* += data.len;
}

pub fn encodeFieldSection(out: []u8, headers: []const Header) types.Error!usize {
    for (headers, 0..) |header, i| {
        try validateHeader(headers[0..i], header);
    }
    if (out.len < 2) return error.Truncated;
    out[0] = 0;
    out[1] = 0;
    var pos: usize = 2;
    for (headers) |header| {
        if (findExact(header)) |index| {
            pos += try encodePrefixedIntMasked(out[pos..], 0xc0, index, 6);
        } else if (findName(header.name)) |index| {
            pos += try encodePrefixedIntMasked(out[pos..], 0x50, index, 4);
            try writePlainString(out, &pos, header.value);
        } else {
            const name_len: u64 = std.math.cast(u64, header.name.len) orelse return error.FrameEncodingError;
            pos += try encodePrefixedIntMasked(out[pos..], 0x20, name_len, 3);
            if (out.len - pos < header.name.len) return error.Truncated;
            @memcpy(out[pos .. pos + header.name.len], header.name);
            pos += header.name.len;
            try writePlainString(out, &pos, header.value);
        }
    }
    return pos;
}

test "static table spot checks" {
    try std.testing.expectEqualStrings(":authority", staticEntry(0).?.name);
    try std.testing.expectEqualStrings("", staticEntry(0).?.value);
    try std.testing.expectEqualStrings(":method", staticEntry(17).?.name);
    try std.testing.expectEqualStrings("GET", staticEntry(17).?.value);
    try std.testing.expectEqualStrings(":status", staticEntry(25).?.name);
    try std.testing.expectEqualStrings("200", staticEntry(25).?.value);
    try std.testing.expectEqualStrings("application/dns-message", staticEntry(30).?.value);
    try std.testing.expectEqualStrings("text/html; charset=utf-8", staticEntry(52).?.value);
    try std.testing.expectEqualStrings("text/plain;charset=utf-8", staticEntry(54).?.value);
    try std.testing.expectEqualStrings("sameorigin", staticEntry(98).?.value);
    try std.testing.expect(staticEntry(99) == null);
    var i: usize = 0;
    while (i < 99) : (i += 1) try std.testing.expect(staticEntry(i) != null);
}

test "prefixed integer boundaries and overlong rejection" {
    const prefixes = [_]u4{ 4, 6, 8 };
    var buf: [16]u8 = undefined;
    for (prefixes) |prefix| {
        const max_prefix: u64 = (@as(u64, 1) << @intCast(prefix)) - 1;
        const values = [_]u64{ 0, 1, max_prefix - 1, max_prefix, max_prefix + 1, 127, 128, 1337, (@as(u64, 1) << 40) + 5 };
        for (values) |value| {
            const n = try encodePrefixedInt(&buf, value, prefix);
            try std.testing.expect(n > 0);
            var pos: usize = 0;
            const decoded = try decodePrefixedInt(buf[0..n], &pos, prefix);
            try std.testing.expectEqual(value, decoded);
            try std.testing.expectEqual(n, pos);
        }
    }
    var pos: usize = 0;
    try std.testing.expectError(error.InvalidFrame, decodePrefixedInt(&.{ 0xff, 0x80, 0x00 }, &pos, 8));
    try std.testing.expectEqual(@as(usize, 0), pos);
    try std.testing.expectError(error.InvalidFrame, decodePrefixedInt(&.{ 0x0f, 0x80, 0x00 }, &pos, 4));
    try std.testing.expectError(error.Truncated, decodePrefixedInt(&.{0x0f}, &pos, 4));
    try std.testing.expectError(error.Truncated, decodePrefixedInt(&.{}, &pos, 8));
}

test "field section encode decode round trip" {
    const headers = [_]Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":path", .value = "/" },
        .{ .name = ":status", .value = "200" },
        .{ .name = "content-type", .value = "text/plain;charset=utf-8" },
        .{ .name = "content-type", .value = "application/octet-stream" },
        .{ .name = "accept-encoding", .value = "gzip, deflate, br" },
        .{ .name = "x-custom-header", .value = "hello" },
        .{ .name = "x-empty", .value = "" },
    };
    var encoded: [512]u8 = undefined;
    const n = try encodeFieldSection(&encoded, &headers);
    try std.testing.expectEqual(@as(u8, 0), encoded[0]);
    try std.testing.expectEqual(@as(u8, 0), encoded[1]);
    try std.testing.expectEqual(@as(u8, 0x5f), encoded[6]);
    try std.testing.expectEqual(@as(u8, 0x1d), encoded[7]);
    try std.testing.expectEqual(@as(u8, 0x18), encoded[8]);
    try std.testing.expectEqual(@as(u8, 0x27), encoded[34]);
    try std.testing.expectEqual(@as(u8, 0x08), encoded[35]);
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const decoded = try decodeFieldSection(arena.allocator(), encoded[0..n], 1024);
    try std.testing.expectEqual(headers.len, decoded.len);
    for (headers, decoded) |want, got| {
        try std.testing.expectEqualStrings(want.name, got.name);
        try std.testing.expectEqualStrings(want.value, got.value);
    }
}

test "huffman names and values decode" {
    const block = [_]u8{
        0x00, 0x00,
        0x70, 0x8c,
        0xf1, 0xe3,
        0xc2, 0xe5,
        0xf2, 0x3a,
        0x6b, 0xa0,
        0xab, 0x90,
        0xf4, 0xff,
        0x2e, 0xa8,
        0xeb, 0x10,
        0x64, 0x9c,
        0xbf, 0x00,
    };
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const decoded = try decodeFieldSection(arena.allocator(), &block, 1024);
    try std.testing.expectEqual(@as(usize, 2), decoded.len);
    try std.testing.expectEqualStrings(":authority", decoded[0].name);
    try std.testing.expectEqualStrings("www.example.com", decoded[0].value);
    try std.testing.expectEqualStrings("no-cache", decoded[1].name);
    try std.testing.expectEqualStrings("", decoded[1].value);
}

test "dynamic references and invalid prefixes rejected" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    try std.testing.expectError(error.DynamicReference, decodeFieldSection(alloc, &.{ 0x01, 0x00 }, 1024));
    try std.testing.expectError(error.DynamicReference, decodeFieldSection(alloc, &.{ 0x00, 0x80, 0x00 }, 1024));
    try std.testing.expectError(error.DynamicReference, decodeFieldSection(alloc, &.{ 0x00, 0x00, 0x80 }, 1024));
    try std.testing.expectError(error.DynamicReference, decodeFieldSection(alloc, &.{ 0x00, 0x00, 0x10 }, 1024));
    try std.testing.expectError(error.DynamicReference, decodeFieldSection(alloc, &.{ 0x00, 0x00, 0x60, 0x00 }, 1024));
    try std.testing.expectError(error.DynamicReference, decodeFieldSection(alloc, &.{ 0x00, 0x00, 0x00 }, 1024));
    try std.testing.expectError(error.InvalidFrame, decodeFieldSection(alloc, &.{ 0x00, 0x00, 0xff, 0x24 }, 1024));
    try std.testing.expectError(error.InvalidFrame, decodeFieldSection(alloc, &.{ 0x00, 0x00, 0xd1, 0xd1 }, 1024));
    try std.testing.expectError(error.Truncated, decodeFieldSection(alloc, &.{0x00}, 1024));
}

test "static literal and empty field section decode" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const empty = try decodeFieldSection(alloc, &.{ 0x00, 0x00 }, 0);
    try std.testing.expectEqual(@as(usize, 0), empty.len);
    var encoded: [16]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 2), try encodeFieldSection(&encoded, &.{}));
    const static_line = try decodeFieldSection(alloc, &.{ 0x00, 0x00, 0xd1 }, 1024);
    try std.testing.expectEqual(@as(usize, 1), static_line.len);
    try std.testing.expectEqualStrings(":method", static_line[0].name);
    try std.testing.expectEqualStrings("GET", static_line[0].value);
    const name_ref = try decodeFieldSection(alloc, &.{ 0x00, 0x00, 0x50, 0x03, 'a', 'b', 'c' }, 1024);
    try std.testing.expectEqualStrings(":authority", name_ref[0].name);
    try std.testing.expectEqualStrings("abc", name_ref[0].value);
    const literal = try decodeFieldSection(alloc, &.{ 0x00, 0x00, 0x23, 'f', 'o', 'o', 0x03, 'b', 'a', 'r' }, 1024);
    try std.testing.expectEqualStrings("foo", literal[0].name);
    try std.testing.expectEqualStrings("bar", literal[0].value);
}

test "max bytes enforcement" {
    const headers = [_]Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = "x-custom", .value = "hello" },
    };
    var encoded: [128]u8 = undefined;
    const n = try encodeFieldSection(&encoded, &headers);
    const exact = 2 + ":method".len + "GET".len + 2 + "x-custom".len + "hello".len;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const decoded = try decodeFieldSection(arena.allocator(), encoded[0..n], exact);
    try std.testing.expectEqual(@as(usize, 2), decoded.len);
    try std.testing.expectError(error.DecodedSizeTooLarge, decodeFieldSection(arena.allocator(), encoded[0..n], exact - 1));
    var small: [2]u8 = undefined;
    try std.testing.expectError(error.Truncated, encodeFieldSection(&small, &headers));
    try std.testing.expectError(error.Truncated, encodeFieldSection(&.{}, &headers));
    const tiny_block = [_]u8{ 0x00, 0x00, 0x21, 'x', 0x00, 0x21, 'x', 0x00 };
    const tiny_ok = try decodeFieldSection(arena.allocator(), &tiny_block, 6);
    try std.testing.expectEqual(@as(usize, 2), tiny_ok.len);
    try std.testing.expectError(error.DecodedSizeTooLarge, decodeFieldSection(arena.allocator(), &tiny_block, 5));
}

test "empty header names and duplicate pseudo headers rejected" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectError(error.InvalidFrame, decodeFieldSection(arena.allocator(), &.{ 0x00, 0x00, 0x20, 0x00 }, 1024));
    var encoded: [64]u8 = undefined;
    try std.testing.expectError(error.InvalidFrame, encodeFieldSection(&encoded, &.{.{ .name = "", .value = "x" }}));
    const duplicate = [_]Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":path", .value = "/" },
        .{ .name = ":method", .value = "HEAD" },
    };
    try std.testing.expectError(error.InvalidFrame, encodeFieldSection(&encoded, &duplicate));
    const ok = [_]Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = "x-repeat", .value = "1" },
        .{ .name = "x-repeat", .value = "2" },
    };
    const n = try encodeFieldSection(&encoded, &ok);
    const decoded = try decodeFieldSection(arena.allocator(), encoded[0..n], 1024);
    try std.testing.expectEqual(ok.len, decoded.len);
}

test "decode error path releases header list" {
    try std.testing.expectError(error.InvalidFrame, decodeFieldSection(std.testing.allocator, &.{ 0x00, 0x00, 0xd1, 0xff, 0x24 }, 1024));
}

test "huffman expansion over decoded cap is distinct from malformed input" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    var decoded_text: [2000]u8 = @splat('a');
    var encoded_text: [4096]u8 = undefined;
    const encoded_len = try huffman.encode(&decoded_text, &encoded_text);
    var block: [8192]u8 = undefined;
    block[0] = 0x00;
    block[1] = 0x00;
    var pos: usize = 2;
    pos += try encodePrefixedInt(block[pos..], 1, 3);
    block[2] |= 0x20;
    block[pos] = 'x';
    pos += 1;
    const value_start = pos;
    pos += try encodePrefixedInt(block[pos..], encoded_len, 7);
    block[value_start] |= 0x80;
    @memcpy(block[pos .. pos + encoded_len], encoded_text[0..encoded_len]);
    pos += encoded_len;
    try std.testing.expectError(error.DecodedSizeTooLarge, decodeFieldSection(alloc, block[0..pos], 1024));
    const decoded = try decodeFieldSection(alloc, block[0..pos], 2003);
    try std.testing.expectEqual(@as(usize, 1), decoded.len);
    try std.testing.expectEqualStrings("x", decoded[0].name);
    try std.testing.expectEqual(@as(usize, 2000), decoded[0].value.len);
}
