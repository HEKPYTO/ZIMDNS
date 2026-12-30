const std = @import("std");
const types = @import("../quic/types.zig");

const Entry = struct {
    code: u32,
    bits: u8,
};

const table = [_]Entry{
    .{ .code = 0x1ff8, .bits = 13 },
    .{ .code = 0x7fffd8, .bits = 23 },
    .{ .code = 0xfffffe2, .bits = 28 },
    .{ .code = 0xfffffe3, .bits = 28 },
    .{ .code = 0xfffffe4, .bits = 28 },
    .{ .code = 0xfffffe5, .bits = 28 },
    .{ .code = 0xfffffe6, .bits = 28 },
    .{ .code = 0xfffffe7, .bits = 28 },
    .{ .code = 0xfffffe8, .bits = 28 },
    .{ .code = 0xffffea, .bits = 24 },
    .{ .code = 0x3ffffffc, .bits = 30 },
    .{ .code = 0xfffffe9, .bits = 28 },
    .{ .code = 0xfffffea, .bits = 28 },
    .{ .code = 0x3ffffffd, .bits = 30 },
    .{ .code = 0xfffffeb, .bits = 28 },
    .{ .code = 0xfffffec, .bits = 28 },
    .{ .code = 0xfffffed, .bits = 28 },
    .{ .code = 0xfffffee, .bits = 28 },
    .{ .code = 0xfffffef, .bits = 28 },
    .{ .code = 0xffffff0, .bits = 28 },
    .{ .code = 0xffffff1, .bits = 28 },
    .{ .code = 0xffffff2, .bits = 28 },
    .{ .code = 0x3ffffffe, .bits = 30 },
    .{ .code = 0xffffff3, .bits = 28 },
    .{ .code = 0xffffff4, .bits = 28 },
    .{ .code = 0xffffff5, .bits = 28 },
    .{ .code = 0xffffff6, .bits = 28 },
    .{ .code = 0xffffff7, .bits = 28 },
    .{ .code = 0xffffff8, .bits = 28 },
    .{ .code = 0xffffff9, .bits = 28 },
    .{ .code = 0xffffffa, .bits = 28 },
    .{ .code = 0xffffffb, .bits = 28 },
    .{ .code = 0x14, .bits = 6 },
    .{ .code = 0x3f8, .bits = 10 },
    .{ .code = 0x3f9, .bits = 10 },
    .{ .code = 0xffa, .bits = 12 },
    .{ .code = 0x1ff9, .bits = 13 },
    .{ .code = 0x15, .bits = 6 },
    .{ .code = 0xf8, .bits = 8 },
    .{ .code = 0x7fa, .bits = 11 },
    .{ .code = 0x3fa, .bits = 10 },
    .{ .code = 0x3fb, .bits = 10 },
    .{ .code = 0xf9, .bits = 8 },
    .{ .code = 0x7fb, .bits = 11 },
    .{ .code = 0xfa, .bits = 8 },
    .{ .code = 0x16, .bits = 6 },
    .{ .code = 0x17, .bits = 6 },
    .{ .code = 0x18, .bits = 6 },
    .{ .code = 0x0, .bits = 5 },
    .{ .code = 0x1, .bits = 5 },
    .{ .code = 0x2, .bits = 5 },
    .{ .code = 0x19, .bits = 6 },
    .{ .code = 0x1a, .bits = 6 },
    .{ .code = 0x1b, .bits = 6 },
    .{ .code = 0x1c, .bits = 6 },
    .{ .code = 0x1d, .bits = 6 },
    .{ .code = 0x1e, .bits = 6 },
    .{ .code = 0x1f, .bits = 6 },
    .{ .code = 0x5c, .bits = 7 },
    .{ .code = 0xfb, .bits = 8 },
    .{ .code = 0x7ffc, .bits = 15 },
    .{ .code = 0x20, .bits = 6 },
    .{ .code = 0xffb, .bits = 12 },
    .{ .code = 0x3fc, .bits = 10 },
    .{ .code = 0x1ffa, .bits = 13 },
    .{ .code = 0x21, .bits = 6 },
    .{ .code = 0x5d, .bits = 7 },
    .{ .code = 0x5e, .bits = 7 },
    .{ .code = 0x5f, .bits = 7 },
    .{ .code = 0x60, .bits = 7 },
    .{ .code = 0x61, .bits = 7 },
    .{ .code = 0x62, .bits = 7 },
    .{ .code = 0x63, .bits = 7 },
    .{ .code = 0x64, .bits = 7 },
    .{ .code = 0x65, .bits = 7 },
    .{ .code = 0x66, .bits = 7 },
    .{ .code = 0x67, .bits = 7 },
    .{ .code = 0x68, .bits = 7 },
    .{ .code = 0x69, .bits = 7 },
    .{ .code = 0x6a, .bits = 7 },
    .{ .code = 0x6b, .bits = 7 },
    .{ .code = 0x6c, .bits = 7 },
    .{ .code = 0x6d, .bits = 7 },
    .{ .code = 0x6e, .bits = 7 },
    .{ .code = 0x6f, .bits = 7 },
    .{ .code = 0x70, .bits = 7 },
    .{ .code = 0x71, .bits = 7 },
    .{ .code = 0x72, .bits = 7 },
    .{ .code = 0xfc, .bits = 8 },
    .{ .code = 0x73, .bits = 7 },
    .{ .code = 0xfd, .bits = 8 },
    .{ .code = 0x1ffb, .bits = 13 },
    .{ .code = 0x7fff0, .bits = 19 },
    .{ .code = 0x1ffc, .bits = 13 },
    .{ .code = 0x3ffc, .bits = 14 },
    .{ .code = 0x22, .bits = 6 },
    .{ .code = 0x7ffd, .bits = 15 },
    .{ .code = 0x3, .bits = 5 },
    .{ .code = 0x23, .bits = 6 },
    .{ .code = 0x4, .bits = 5 },
    .{ .code = 0x24, .bits = 6 },
    .{ .code = 0x5, .bits = 5 },
    .{ .code = 0x25, .bits = 6 },
    .{ .code = 0x26, .bits = 6 },
    .{ .code = 0x27, .bits = 6 },
    .{ .code = 0x6, .bits = 5 },
    .{ .code = 0x74, .bits = 7 },
    .{ .code = 0x75, .bits = 7 },
    .{ .code = 0x28, .bits = 6 },
    .{ .code = 0x29, .bits = 6 },
    .{ .code = 0x2a, .bits = 6 },
    .{ .code = 0x7, .bits = 5 },
    .{ .code = 0x2b, .bits = 6 },
    .{ .code = 0x76, .bits = 7 },
    .{ .code = 0x2c, .bits = 6 },
    .{ .code = 0x8, .bits = 5 },
    .{ .code = 0x9, .bits = 5 },
    .{ .code = 0x2d, .bits = 6 },
    .{ .code = 0x77, .bits = 7 },
    .{ .code = 0x78, .bits = 7 },
    .{ .code = 0x79, .bits = 7 },
    .{ .code = 0x7a, .bits = 7 },
    .{ .code = 0x7b, .bits = 7 },
    .{ .code = 0x7ffe, .bits = 15 },
    .{ .code = 0x7fc, .bits = 11 },
    .{ .code = 0x3ffd, .bits = 14 },
    .{ .code = 0x1ffd, .bits = 13 },
    .{ .code = 0xffffffc, .bits = 28 },
    .{ .code = 0xfffe6, .bits = 20 },
    .{ .code = 0x3fffd2, .bits = 22 },
    .{ .code = 0xfffe7, .bits = 20 },
    .{ .code = 0xfffe8, .bits = 20 },
    .{ .code = 0x3fffd3, .bits = 22 },
    .{ .code = 0x3fffd4, .bits = 22 },
    .{ .code = 0x3fffd5, .bits = 22 },
    .{ .code = 0x7fffd9, .bits = 23 },
    .{ .code = 0x3fffd6, .bits = 22 },
    .{ .code = 0x7fffda, .bits = 23 },
    .{ .code = 0x7fffdb, .bits = 23 },
    .{ .code = 0x7fffdc, .bits = 23 },
    .{ .code = 0x7fffdd, .bits = 23 },
    .{ .code = 0x7fffde, .bits = 23 },
    .{ .code = 0xffffeb, .bits = 24 },
    .{ .code = 0x7fffdf, .bits = 23 },
    .{ .code = 0xffffec, .bits = 24 },
    .{ .code = 0xffffed, .bits = 24 },
    .{ .code = 0x3fffd7, .bits = 22 },
    .{ .code = 0x7fffe0, .bits = 23 },
    .{ .code = 0xffffee, .bits = 24 },
    .{ .code = 0x7fffe1, .bits = 23 },
    .{ .code = 0x7fffe2, .bits = 23 },
    .{ .code = 0x7fffe3, .bits = 23 },
    .{ .code = 0x7fffe4, .bits = 23 },
    .{ .code = 0x1fffdc, .bits = 21 },
    .{ .code = 0x3fffd8, .bits = 22 },
    .{ .code = 0x7fffe5, .bits = 23 },
    .{ .code = 0x3fffd9, .bits = 22 },
    .{ .code = 0x7fffe6, .bits = 23 },
    .{ .code = 0x7fffe7, .bits = 23 },
    .{ .code = 0xffffef, .bits = 24 },
    .{ .code = 0x3fffda, .bits = 22 },
    .{ .code = 0x1fffdd, .bits = 21 },
    .{ .code = 0xfffe9, .bits = 20 },
    .{ .code = 0x3fffdb, .bits = 22 },
    .{ .code = 0x3fffdc, .bits = 22 },
    .{ .code = 0x7fffe8, .bits = 23 },
    .{ .code = 0x7fffe9, .bits = 23 },
    .{ .code = 0x1fffde, .bits = 21 },
    .{ .code = 0x7fffea, .bits = 23 },
    .{ .code = 0x3fffdd, .bits = 22 },
    .{ .code = 0x3fffde, .bits = 22 },
    .{ .code = 0xfffff0, .bits = 24 },
    .{ .code = 0x1fffdf, .bits = 21 },
    .{ .code = 0x3fffdf, .bits = 22 },
    .{ .code = 0x7fffeb, .bits = 23 },
    .{ .code = 0x7fffec, .bits = 23 },
    .{ .code = 0x1fffe0, .bits = 21 },
    .{ .code = 0x1fffe1, .bits = 21 },
    .{ .code = 0x3fffe0, .bits = 22 },
    .{ .code = 0x1fffe2, .bits = 21 },
    .{ .code = 0x7fffed, .bits = 23 },
    .{ .code = 0x3fffe1, .bits = 22 },
    .{ .code = 0x7fffee, .bits = 23 },
    .{ .code = 0x7fffef, .bits = 23 },
    .{ .code = 0xfffea, .bits = 20 },
    .{ .code = 0x3fffe2, .bits = 22 },
    .{ .code = 0x3fffe3, .bits = 22 },
    .{ .code = 0x3fffe4, .bits = 22 },
    .{ .code = 0x7ffff0, .bits = 23 },
    .{ .code = 0x3fffe5, .bits = 22 },
    .{ .code = 0x3fffe6, .bits = 22 },
    .{ .code = 0x7ffff1, .bits = 23 },
    .{ .code = 0x3ffffe0, .bits = 26 },
    .{ .code = 0x3ffffe1, .bits = 26 },
    .{ .code = 0xfffeb, .bits = 20 },
    .{ .code = 0x7fff1, .bits = 19 },
    .{ .code = 0x3fffe7, .bits = 22 },
    .{ .code = 0x7ffff2, .bits = 23 },
    .{ .code = 0x3fffe8, .bits = 22 },
    .{ .code = 0x1ffffec, .bits = 25 },
    .{ .code = 0x3ffffe2, .bits = 26 },
    .{ .code = 0x3ffffe3, .bits = 26 },
    .{ .code = 0x3ffffe4, .bits = 26 },
    .{ .code = 0x7ffffde, .bits = 27 },
    .{ .code = 0x7ffffdf, .bits = 27 },
    .{ .code = 0x3ffffe5, .bits = 26 },
    .{ .code = 0xfffff1, .bits = 24 },
    .{ .code = 0x1ffffed, .bits = 25 },
    .{ .code = 0x7fff2, .bits = 19 },
    .{ .code = 0x1fffe3, .bits = 21 },
    .{ .code = 0x3ffffe6, .bits = 26 },
    .{ .code = 0x7ffffe0, .bits = 27 },
    .{ .code = 0x7ffffe1, .bits = 27 },
    .{ .code = 0x3ffffe7, .bits = 26 },
    .{ .code = 0x7ffffe2, .bits = 27 },
    .{ .code = 0xfffff2, .bits = 24 },
    .{ .code = 0x1fffe4, .bits = 21 },
    .{ .code = 0x1fffe5, .bits = 21 },
    .{ .code = 0x3ffffe8, .bits = 26 },
    .{ .code = 0x3ffffe9, .bits = 26 },
    .{ .code = 0xffffffd, .bits = 28 },
    .{ .code = 0x7ffffe3, .bits = 27 },
    .{ .code = 0x7ffffe4, .bits = 27 },
    .{ .code = 0x7ffffe5, .bits = 27 },
    .{ .code = 0xfffec, .bits = 20 },
    .{ .code = 0xfffff3, .bits = 24 },
    .{ .code = 0xfffed, .bits = 20 },
    .{ .code = 0x1fffe6, .bits = 21 },
    .{ .code = 0x3fffe9, .bits = 22 },
    .{ .code = 0x1fffe7, .bits = 21 },
    .{ .code = 0x1fffe8, .bits = 21 },
    .{ .code = 0x7ffff3, .bits = 23 },
    .{ .code = 0x3fffea, .bits = 22 },
    .{ .code = 0x3fffeb, .bits = 22 },
    .{ .code = 0x1ffffee, .bits = 25 },
    .{ .code = 0x1ffffef, .bits = 25 },
    .{ .code = 0xfffff4, .bits = 24 },
    .{ .code = 0xfffff5, .bits = 24 },
    .{ .code = 0x3ffffea, .bits = 26 },
    .{ .code = 0x7ffff4, .bits = 23 },
    .{ .code = 0x3ffffeb, .bits = 26 },
    .{ .code = 0x7ffffe6, .bits = 27 },
    .{ .code = 0x3ffffec, .bits = 26 },
    .{ .code = 0x3ffffed, .bits = 26 },
    .{ .code = 0x7ffffe7, .bits = 27 },
    .{ .code = 0x7ffffe8, .bits = 27 },
    .{ .code = 0x7ffffe9, .bits = 27 },
    .{ .code = 0x7ffffea, .bits = 27 },
    .{ .code = 0x7ffffeb, .bits = 27 },
    .{ .code = 0xffffffe, .bits = 28 },
    .{ .code = 0x7ffffec, .bits = 27 },
    .{ .code = 0x7ffffed, .bits = 27 },
    .{ .code = 0x7ffffee, .bits = 27 },
    .{ .code = 0x7ffffef, .bits = 27 },
    .{ .code = 0x7fffff0, .bits = 27 },
    .{ .code = 0x3ffffee, .bits = 26 },
    .{ .code = 0x3fffffff, .bits = 30 },
};

const no_symbol: u16 = 0xffff;

const Node = struct {
    child: [2]u16 = .{ 0, 0 },
    symbol: u16 = no_symbol,
};

const trie = blk: {
    @setEvalBranchQuota(100000);
    var nodes: [1024]Node = @splat(.{});
    var count: usize = 1;
    for (table, 0..) |entry, sym| {
        var node: usize = 0;
        var bit_index: u8 = entry.bits;
        while (bit_index > 0) {
            bit_index -= 1;
            const shift: u5 = @intCast(bit_index);
            const bit: usize = @intCast((entry.code >> shift) & 1);
            if (nodes[node].child[bit] == 0) {
                nodes[count] = .{};
                nodes[node].child[bit] = @intCast(count);
                node = count;
                count += 1;
            } else {
                node = nodes[node].child[bit];
            }
        }
        nodes[node].symbol = @intCast(sym);
    }
    break :blk nodes;
};

pub fn encodedLen(src: []const u8) types.Error!usize {
    var total: u128 = 0;
    for (src) |byte| total += table[byte].bits;
    const bytes = (total + 7) / 8;
    if (bytes > std.math.maxInt(usize)) return error.FrameEncodingError;
    return @intCast(bytes);
}

pub fn encode(src: []const u8, out: []u8) types.Error!usize {
    const needed = try encodedLen(src);
    if (out.len < needed) return error.Truncated;
    var acc: u64 = 0;
    var nbits: u8 = 0;
    var written: usize = 0;
    for (src) |byte| {
        const entry = table[byte];
        acc = (acc << @intCast(entry.bits)) | entry.code;
        nbits += entry.bits;
        while (nbits >= 8) {
            nbits -= 8;
            out[written] = @intCast((acc >> @intCast(nbits)) & 0xff);
            written += 1;
        }
    }
    if (nbits > 0) {
        const pad: u8 = 8 - nbits;
        const pad_mask: u64 = (@as(u64, 1) << @intCast(pad)) - 1;
        out[written] = @intCast(((acc << @intCast(pad)) | pad_mask) & 0xff);
        written += 1;
    }
    return written;
}

pub fn decode(src: []const u8, out: []u8) types.Error!usize {
    var node: usize = 0;
    var written: usize = 0;
    var bits_in_symbol: u8 = 0;
    var all_ones = true;
    for (src) |byte| {
        var bit_i: u4 = 8;
        while (bit_i > 0) {
            bit_i -= 1;
            const bit: usize = @intCast((byte >> @intCast(bit_i)) & 1);
            bits_in_symbol += 1;
            if (bit == 0) all_ones = false;
            const next = trie[node].child[bit];
            if (next == 0) return error.InvalidFrame;
            node = next;
            const sym = trie[node].symbol;
            if (sym != no_symbol) {
                if (sym == 256) return error.InvalidFrame;
                if (written >= out.len) return error.Truncated;
                out[written] = @intCast(sym);
                written += 1;
                node = 0;
                bits_in_symbol = 0;
                all_ones = true;
            }
        }
    }
    if (node != 0) {
        if (bits_in_symbol > 7) return error.InvalidFrame;
        if (!all_ones) return error.Truncated;
    }
    return written;
}

test "rfc7541 huffman vectors" {
    const Vector = struct { plain: []const u8, encoded: []const u8 };
    const vectors = [_]Vector{
        .{ .plain = "www.example.com", .encoded = &.{ 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff } },
        .{ .plain = "no-cache", .encoded = &.{ 0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf } },
        .{ .plain = "custom-key", .encoded = &.{ 0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f } },
        .{ .plain = "custom-value", .encoded = &.{ 0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf } },
        .{ .plain = "302", .encoded = &.{ 0x64, 0x02 } },
        .{ .plain = "307", .encoded = &.{ 0x64, 0x0e, 0xff } },
        .{ .plain = "private", .encoded = &.{ 0xae, 0xc3, 0x77, 0x1a, 0x4b } },
        .{ .plain = "gzip", .encoded = &.{ 0x9b, 0xd9, 0xab } },
        .{ .plain = "Mon, 21 Oct 2013 20:13:21 GMT", .encoded = &.{ 0xd0, 0x7a, 0xbe, 0x94, 0x10, 0x54, 0xd4, 0x44, 0xa8, 0x20, 0x05, 0x95, 0x04, 0x0b, 0x81, 0x66, 0xe0, 0x82, 0xa6, 0x2d, 0x1b, 0xff } },
        .{ .plain = "Mon, 21 Oct 2013 20:13:22 GMT", .encoded = &.{ 0xd0, 0x7a, 0xbe, 0x94, 0x10, 0x54, 0xd4, 0x44, 0xa8, 0x20, 0x05, 0x95, 0x04, 0x0b, 0x81, 0x66, 0xe0, 0x84, 0xa6, 0x2d, 0x1b, 0xff } },
        .{ .plain = "https://www.example.com", .encoded = &.{ 0x9d, 0x29, 0xad, 0x17, 0x18, 0x63, 0xc7, 0x8f, 0x0b, 0x97, 0xc8, 0xe9, 0xae, 0x82, 0xae, 0x43, 0xd3 } },
        .{ .plain = "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1", .encoded = &.{ 0x94, 0xe7, 0x82, 0x1d, 0xd7, 0xf2, 0xe6, 0xc7, 0xb3, 0x35, 0xdf, 0xdf, 0xcd, 0x5b, 0x39, 0x60, 0xd5, 0xaf, 0x27, 0x08, 0x7f, 0x36, 0x72, 0xc1, 0xab, 0x27, 0x0f, 0xb5, 0x29, 0x1f, 0x95, 0x87, 0x31, 0x60, 0x65, 0xc0, 0x03, 0xed, 0x4e, 0xe5, 0xb1, 0x06, 0x3d, 0x50, 0x07 } },
    };
    var encoded_buf: [64]u8 = undefined;
    var decoded_buf: [64]u8 = undefined;
    for (vectors) |v| {
        try std.testing.expectEqual(v.encoded.len, try encodedLen(v.plain));
        const n = try encode(v.plain, &encoded_buf);
        try std.testing.expectEqual(v.encoded.len, n);
        try std.testing.expectEqualSlices(u8, v.encoded, encoded_buf[0..n]);
        const m = try decode(v.encoded, &decoded_buf);
        try std.testing.expectEqual(v.plain.len, m);
        try std.testing.expectEqualSlices(u8, v.plain, decoded_buf[0..m]);
    }
}

test "rfc7541 appendix b high byte golden vectors" {
    const Vector = struct { plain: []const u8, encoded: []const u8 };
    const vectors = [_]Vector{
        .{ .plain = &.{0x00}, .encoded = &.{ 0xff, 0xc7 } },
        .{ .plain = &.{0x7f}, .encoded = &.{ 0xff, 0xff, 0xff, 0xcf } },
        .{ .plain = &.{0x80}, .encoded = &.{ 0xff, 0xfe, 0x6f } },
        .{ .plain = &.{0x8f}, .encoded = &.{ 0xff, 0xff, 0xbf } },
        .{ .plain = &.{0xa0}, .encoded = &.{ 0xff, 0xff, 0x6b } },
        .{ .plain = &.{0xfe}, .encoded = &.{ 0xff, 0xff, 0xfe, 0x1f } },
        .{ .plain = &.{0xff}, .encoded = &.{ 0xff, 0xff, 0xfb, 0xbf } },
        .{ .plain = &.{ 0x00, 0x7f, 0x80, 0x9f, 0xfe, 0xff }, .encoded = &.{ 0xff, 0xc7, 0xff, 0xff, 0xfe, 0x7f, 0xff, 0x37, 0xff, 0xff, 0x7f, 0xff, 0xff, 0xf0, 0xff, 0xff, 0xfb, 0xbf } },
    };
    var encoded_buf: [32]u8 = undefined;
    var decoded_buf: [16]u8 = undefined;
    for (vectors) |v| {
        try std.testing.expectEqual(v.encoded.len, try encodedLen(v.plain));
        const n = try encode(v.plain, &encoded_buf);
        try std.testing.expectEqual(v.encoded.len, n);
        try std.testing.expectEqualSlices(u8, v.encoded, encoded_buf[0..n]);
        const m = try decode(v.encoded, &decoded_buf);
        try std.testing.expectEqual(v.plain.len, m);
        try std.testing.expectEqualSlices(u8, v.plain, decoded_buf[0..m]);
    }
}

test "huffman rejects invalid inputs and small buffers" {
    var out: [16]u8 = undefined;
    try std.testing.expectError(error.InvalidFrame, decode(&.{ 0xff, 0xff, 0xff, 0xff }, &out));
    try std.testing.expectError(error.InvalidFrame, decode(&.{0xff}, &out));
    try std.testing.expectError(error.Truncated, decode(&.{0x00}, &out));
    try std.testing.expectError(error.Truncated, decode(&.{ 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff }, out[0..11]));
    try std.testing.expectError(error.Truncated, encode("www.example.com", out[0..11]));
    var dec: [32]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), try decode("", &dec));
    try std.testing.expectEqual(@as(usize, 0), try encode("", &dec));
}
