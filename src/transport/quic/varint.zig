const std = @import("std");
const types = @import("types.zig");

pub const Error = types.Error;
pub const max_varint = types.max_varint;

pub const Decoded = struct {
    value: u64,
    len: usize,
};

pub fn decode(bytes: []const u8) Error!Decoded {
    if (bytes.len == 0) return error.Truncated;
    const first = bytes[0];
    const prefix: u2 = @truncate(first >> 6);
    const len: usize = switch (prefix) {
        0 => 1,
        1 => 2,
        2 => 4,
        3 => 8,
    };
    if (bytes.len < len) return error.Truncated;
    var value: u64 = first & 0x3f;
    var i: usize = 1;
    while (i < len) : (i += 1) {
        value = (value << 8) | bytes[i];
    }
    return .{ .value = value, .len = len };
}

pub fn decodeAt(bytes: []const u8, pos: *usize) Error!u64 {
    if (pos.* > bytes.len) return error.Truncated;
    const decoded = try decode(bytes[pos.*..]);
    pos.* += decoded.len;
    return decoded.value;
}

pub fn encodedLen(value: u64) Error!usize {
    if (value > max_varint) return error.InvalidVarint;
    if (value < (1 << 6)) return 1;
    if (value < (1 << 14)) return 2;
    if (value < (1 << 30)) return 4;
    return 8;
}

pub fn encode(out: []u8, value: u64) Error!usize {
    const len = try encodedLen(value);
    if (out.len < len) return error.Truncated;
    switch (len) {
        1 => {
            out[0] = @intCast(value & 0xff);
        },
        2 => {
            out[0] = @intCast(((value >> 8) & 0x3f) | 0x40);
            out[1] = @intCast(value & 0xff);
        },
        4 => {
            out[0] = @intCast(((value >> 24) & 0x3f) | 0x80);
            out[1] = @intCast((value >> 16) & 0xff);
            out[2] = @intCast((value >> 8) & 0xff);
            out[3] = @intCast(value & 0xff);
        },
        8 => {
            out[0] = @intCast(((value >> 56) & 0x3f) | 0xc0);
            out[1] = @intCast((value >> 48) & 0xff);
            out[2] = @intCast((value >> 40) & 0xff);
            out[3] = @intCast((value >> 32) & 0xff);
            out[4] = @intCast((value >> 24) & 0xff);
            out[5] = @intCast((value >> 16) & 0xff);
            out[6] = @intCast((value >> 8) & 0xff);
            out[7] = @intCast(value & 0xff);
        },
        else => unreachable,
    }
    return len;
}

test "varint boundaries round trip" {
    const values = [_]u64{
        0,
        63,
        64,
        16383,
        16384,
        (1 << 30) - 1,
        1 << 30,
        max_varint,
    };
    const expected_lens = [_]usize{ 1, 1, 2, 2, 4, 4, 8, 8 };
    var buf: [8]u8 = undefined;
    for (values, expected_lens) |value, expected_len| {
        const len = try encodedLen(value);
        try std.testing.expectEqual(expected_len, len);
        const written = try encode(&buf, value);
        try std.testing.expectEqual(expected_len, written);
        const decoded = try decode(buf[0..written]);
        try std.testing.expectEqual(value, decoded.value);
        try std.testing.expectEqual(expected_len, decoded.len);
        var pos: usize = 0;
        const at = try decodeAt(buf[0..written], &pos);
        try std.testing.expectEqual(value, at);
        try std.testing.expectEqual(expected_len, pos);
    }
}

test "varint wire encodings" {
    var buf: [8]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 1), try encode(&buf, 37));
    try std.testing.expectEqualSlices(u8, &[_]u8{0x25}, buf[0..1]);
    try std.testing.expectEqual(@as(usize, 2), try encode(&buf, 15293));
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x7b, 0xbd }, buf[0..2]);
    try std.testing.expectEqual(@as(usize, 4), try encode(&buf, 494878333));
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x9d, 0x7f, 0x3e, 0x7d }, buf[0..4]);
    try std.testing.expectEqual(@as(usize, 8), try encode(&buf, max_varint));
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }, buf[0..8]);

    const two = try decode(&[_]u8{ 0x40, 0x25 });
    try std.testing.expectEqual(@as(u64, 37), two.value);
    try std.testing.expectEqual(@as(usize, 2), two.len);
    const four = try decode(&[_]u8{ 0x80, 0x00, 0x00, 0x25 });
    try std.testing.expectEqual(@as(u64, 37), four.value);
    try std.testing.expectEqual(@as(usize, 4), four.len);
    const eight = try decode(&[_]u8{ 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x25 });
    try std.testing.expectEqual(@as(u64, 37), eight.value);
    try std.testing.expectEqual(@as(usize, 8), eight.len);
}

test "varint encode contraction" {
    const decoded = try decode(&[_]u8{ 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x25 });
    try std.testing.expectEqual(@as(u64, 37), decoded.value);
    var buf: [8]u8 = undefined;
    @memset(&buf, 0xaa);
    const written = try encode(&buf, decoded.value);
    try std.testing.expectEqual(@as(usize, 1), written);
    try std.testing.expectEqualSlices(u8, &[_]u8{0x25}, buf[0..1]);
    try std.testing.expectEqual(@as(u8, 0xaa), buf[1]);
}

test "varint rejects truncation and oversized values" {
    try std.testing.expectError(error.Truncated, decode(&[_]u8{}));
    try std.testing.expectError(error.Truncated, decode(&[_]u8{0x40}));
    try std.testing.expectError(error.Truncated, decode(&[_]u8{ 0x80, 0x00 }));
    try std.testing.expectError(error.Truncated, decode(&[_]u8{ 0xc0, 0x00, 0x00, 0x00, 0x00 }));
    try std.testing.expectError(error.InvalidVarint, encodedLen(max_varint + 1));
    try std.testing.expectError(error.InvalidVarint, encodedLen(std.math.maxInt(u64)));
    var buf: [8]u8 = undefined;
    try std.testing.expectError(error.InvalidVarint, encode(&buf, max_varint + 1));
    try std.testing.expectError(error.Truncated, encode(buf[0..0], 0));
    try std.testing.expectError(error.Truncated, encode(buf[0..1], 64));
    try std.testing.expectError(error.Truncated, encode(buf[0..3], 1 << 30));
}

test "varint decodeAt does not advance on failure" {
    var pos: usize = 1;
    try std.testing.expectError(error.Truncated, decodeAt(&[_]u8{ 0x01, 0xc0 }, &pos));
    try std.testing.expectEqual(@as(usize, 1), pos);
    const value = try decodeAt(&[_]u8{ 0x01, 0x40, 0x25 }, &pos);
    try std.testing.expectEqual(@as(u64, 37), value);
    try std.testing.expectEqual(@as(usize, 3), pos);
    var out_of_range: usize = 4;
    try std.testing.expectError(error.Truncated, decodeAt(&[_]u8{0x01}, &out_of_range));
    try std.testing.expectEqual(@as(usize, 4), out_of_range);
}
