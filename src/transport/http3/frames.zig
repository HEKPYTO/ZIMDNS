const std = @import("std");
const types = @import("../quic/types.zig");
const varint = @import("../quic/varint.zig");

pub const DATA: u64 = 0x00;
pub const HEADERS: u64 = 0x01;
pub const CANCEL_PUSH: u64 = 0x03;
pub const SETTINGS: u64 = 0x04;
pub const PUSH_PROMISE: u64 = 0x05;
pub const GOAWAY: u64 = 0x07;
pub const MAX_PUSH_ID: u64 = 0x0d;

pub const Setting = struct {
    id: u64,
    value: u64,
};

pub const Settings = struct {
    max_field_section_size: ?u64 = null,
    qpack_max_table_capacity: ?u64 = null,
    qpack_blocked_streams: ?u64 = null,
    raw: ?[]const u8 = null,
};

pub const PushPromise = struct {
    push_id: u64,
    field_section: []const u8,
};

pub const UnknownFrame = struct {
    frame_type: u64,
    payload: []const u8,
};

pub const Frame = union(enum) {
    data: []const u8,
    headers: []const u8,
    cancel_push: u64,
    settings: Settings,
    push_promise: PushPromise,
    goaway: u64,
    max_push_id: u64,
    unknown: UnknownFrame,
};

fn decodeSingleVarint(payload: []const u8) types.Error!u64 {
    var p: usize = 0;
    const value = try varint.decodeAt(payload, &p);
    if (p != payload.len) return error.InvalidFrame;
    return value;
}

fn decodeSettings(payload: []const u8) types.Error!Settings {
    var settings = Settings{ .raw = payload };
    var seen_known: u8 = 0;
    var seen_unknown: std.AutoHashMapUnmanaged(u64, void) = .empty;
    defer seen_unknown.deinit(std.heap.smp_allocator);
    var pos: usize = 0;
    while (pos < payload.len) {
        const id = try varint.decodeAt(payload, &pos);
        const value = try varint.decodeAt(payload, &pos);
        if (id >= 0x02 and id <= 0x05) return error.InvalidFrame;
        const known_bit: u8 = switch (id) {
            0x01 => 1,
            0x06 => 2,
            0x07 => 4,
            else => 0,
        };
        if (known_bit != 0) {
            if ((seen_known & known_bit) != 0) return error.InvalidFrame;
            seen_known |= known_bit;
        } else {
            const gop = seen_unknown.getOrPut(std.heap.smp_allocator, id) catch return error.FrameEncodingError;
            if (gop.found_existing) return error.InvalidFrame;
        }
        switch (id) {
            0x01 => settings.qpack_max_table_capacity = value,
            0x06 => settings.max_field_section_size = value,
            0x07 => settings.qpack_blocked_streams = value,
            else => {},
        }
    }
    return settings;
}

pub fn decode(bytes: []const u8, pos: *usize) types.Error!Frame {
    if (pos.* >= bytes.len) return error.Truncated;
    var p = pos.*;
    const frame_type = try varint.decodeAt(bytes, &p);
    const length = try varint.decodeAt(bytes, &p);
    const len_usize = std.math.cast(usize, length) orelse return error.Truncated;
    if (len_usize > bytes.len - p) return error.Truncated;
    const payload = bytes[p .. p + len_usize];
    p += len_usize;
    const frame: Frame = switch (frame_type) {
        DATA => .{ .data = payload },
        HEADERS => .{ .headers = payload },
        CANCEL_PUSH => .{ .cancel_push = try decodeSingleVarint(payload) },
        SETTINGS => .{ .settings = try decodeSettings(payload) },
        PUSH_PROMISE => blk: {
            var q: usize = 0;
            const push_id = try varint.decodeAt(payload, &q);
            break :blk .{ .push_promise = .{ .push_id = push_id, .field_section = payload[q..] } };
        },
        GOAWAY => .{ .goaway = try decodeSingleVarint(payload) },
        MAX_PUSH_ID => .{ .max_push_id = try decodeSingleVarint(payload) },
        else => .{ .unknown = .{ .frame_type = frame_type, .payload = payload } },
    };
    pos.* = p;
    return frame;
}

fn settingLen(id: u64, value: u64) types.Error!usize {
    const id_len = try varint.encodedLen(id);
    const value_len = try varint.encodedLen(value);
    return std.math.add(usize, id_len, value_len) catch return error.FrameEncodingError;
}

fn settingsBodyLen(settings: Settings) types.Error!usize {
    var total: usize = 0;
    var seen: u8 = 0;
    if (settings.raw) |raw| {
        var pos: usize = 0;
        while (pos < raw.len) {
            const pair_start = pos;
            const id = try varint.decodeAt(raw, &pos);
            _ = try varint.decodeAt(raw, &pos);
            switch (id) {
                0x01 => {
                    seen |= 1;
                    if (settings.qpack_max_table_capacity) |value| total += try settingLen(id, value);
                },
                0x06 => {
                    seen |= 2;
                    if (settings.max_field_section_size) |value| total += try settingLen(id, value);
                },
                0x07 => {
                    seen |= 4;
                    if (settings.qpack_blocked_streams) |value| total += try settingLen(id, value);
                },
                else => total += pos - pair_start,
            }
        }
    }
    if ((seen & 1) == 0) {
        if (settings.qpack_max_table_capacity) |value| total += try settingLen(0x01, value);
    }
    if ((seen & 2) == 0) {
        if (settings.max_field_section_size) |value| total += try settingLen(0x06, value);
    }
    if ((seen & 4) == 0) {
        if (settings.qpack_blocked_streams) |value| total += try settingLen(0x07, value);
    }
    return total;
}

pub fn encodedLen(frame: Frame) types.Error!usize {
    var frame_type: u64 = undefined;
    var body_len: usize = 0;
    switch (frame) {
        .data => |payload| {
            frame_type = DATA;
            body_len = payload.len;
        },
        .headers => |payload| {
            frame_type = HEADERS;
            body_len = payload.len;
        },
        .cancel_push => |id| {
            frame_type = CANCEL_PUSH;
            body_len = try varint.encodedLen(id);
        },
        .settings => |settings| {
            frame_type = SETTINGS;
            body_len = try settingsBodyLen(settings);
        },
        .push_promise => |promise| {
            frame_type = PUSH_PROMISE;
            const id_len = try varint.encodedLen(promise.push_id);
            body_len = std.math.add(usize, id_len, promise.field_section.len) catch return error.FrameEncodingError;
        },
        .goaway => |id| {
            frame_type = GOAWAY;
            body_len = try varint.encodedLen(id);
        },
        .max_push_id => |id| {
            frame_type = MAX_PUSH_ID;
            body_len = try varint.encodedLen(id);
        },
        .unknown => |unknown| {
            frame_type = unknown.frame_type;
            body_len = unknown.payload.len;
        },
    }
    const body_len_u64: u64 = std.math.cast(u64, body_len) orelse return error.FrameEncodingError;
    const header_len = try varint.encodedLen(frame_type);
    const length_len = try varint.encodedLen(body_len_u64);
    var total = std.math.add(usize, header_len, length_len) catch return error.FrameEncodingError;
    total = std.math.add(usize, total, body_len) catch return error.FrameEncodingError;
    return total;
}

fn writeVarint(out: []u8, pos: *usize, value: u64) types.Error!void {
    pos.* += try varint.encode(out[pos.*..], value);
}

fn writeBytes(out: []u8, pos: *usize, data: []const u8) void {
    @memcpy(out[pos.* .. pos.* + data.len], data);
    pos.* += data.len;
}

fn writeSetting(out: []u8, pos: *usize, id: u64, value: u64) types.Error!void {
    try writeVarint(out, pos, id);
    try writeVarint(out, pos, value);
}

pub fn encode(out: []u8, frame: Frame) types.Error!usize {
    const total = try encodedLen(frame);
    if (out.len < total) return error.Truncated;
    var p: usize = 0;
    switch (frame) {
        .data => |payload| {
            try writeVarint(out, &p, DATA);
            try writeVarint(out, &p, @intCast(payload.len));
            writeBytes(out, &p, payload);
        },
        .headers => |payload| {
            try writeVarint(out, &p, HEADERS);
            try writeVarint(out, &p, @intCast(payload.len));
            writeBytes(out, &p, payload);
        },
        .cancel_push => |id| {
            try writeVarint(out, &p, CANCEL_PUSH);
            try writeVarint(out, &p, @intCast(try varint.encodedLen(id)));
            try writeVarint(out, &p, id);
        },
        .settings => |settings| {
            try writeVarint(out, &p, SETTINGS);
            const body_len = try settingsBodyLen(settings);
            try writeVarint(out, &p, @intCast(body_len));
            var seen: u8 = 0;
            if (settings.raw) |raw| {
                var raw_pos: usize = 0;
                while (raw_pos < raw.len) {
                    const pair_start = raw_pos;
                    const id = try varint.decodeAt(raw, &raw_pos);
                    _ = try varint.decodeAt(raw, &raw_pos);
                    switch (id) {
                        0x01 => {
                            seen |= 1;
                            if (settings.qpack_max_table_capacity) |value| try writeSetting(out, &p, id, value);
                        },
                        0x06 => {
                            seen |= 2;
                            if (settings.max_field_section_size) |value| try writeSetting(out, &p, id, value);
                        },
                        0x07 => {
                            seen |= 4;
                            if (settings.qpack_blocked_streams) |value| try writeSetting(out, &p, id, value);
                        },
                        else => writeBytes(out, &p, raw[pair_start..raw_pos]),
                    }
                }
            }
            if ((seen & 1) == 0) {
                if (settings.qpack_max_table_capacity) |value| try writeSetting(out, &p, 0x01, value);
            }
            if ((seen & 2) == 0) {
                if (settings.max_field_section_size) |value| try writeSetting(out, &p, 0x06, value);
            }
            if ((seen & 4) == 0) {
                if (settings.qpack_blocked_streams) |value| try writeSetting(out, &p, 0x07, value);
            }
        },
        .push_promise => |promise| {
            try writeVarint(out, &p, PUSH_PROMISE);
            const id_len = try varint.encodedLen(promise.push_id);
            try writeVarint(out, &p, @intCast(id_len + promise.field_section.len));
            try writeVarint(out, &p, promise.push_id);
            writeBytes(out, &p, promise.field_section);
        },
        .goaway => |id| {
            try writeVarint(out, &p, GOAWAY);
            try writeVarint(out, &p, @intCast(try varint.encodedLen(id)));
            try writeVarint(out, &p, id);
        },
        .max_push_id => |id| {
            try writeVarint(out, &p, MAX_PUSH_ID);
            try writeVarint(out, &p, @intCast(try varint.encodedLen(id)));
            try writeVarint(out, &p, id);
        },
        .unknown => |unknown| {
            try writeVarint(out, &p, unknown.frame_type);
            try writeVarint(out, &p, @intCast(unknown.payload.len));
            writeBytes(out, &p, unknown.payload);
        },
    }
    return p;
}

test "every frame round trips" {
    const Case = struct {
        frame: Frame,
        max_varint_test: bool = false,
    };
    const cases = [_]Case{
        .{ .frame = .{ .data = "hello world" } },
        .{ .frame = .{ .data = "" } },
        .{ .frame = .{ .headers = &.{ 0x00, 0x00, 0xd1 } } },
        .{ .frame = .{ .headers = "" } },
        .{ .frame = .{ .cancel_push = 0 } },
        .{ .frame = .{ .cancel_push = 12345 } },
        .{ .frame = .{ .cancel_push = types.max_varint } },
        .{ .frame = .{ .settings = .{} } },
        .{ .frame = .{ .settings = .{ .max_field_section_size = 65536 } } },
        .{ .frame = .{ .settings = .{
            .max_field_section_size = 16384,
            .qpack_max_table_capacity = 4096,
            .qpack_blocked_streams = 100,
        } } },
        .{ .frame = .{ .push_promise = .{ .push_id = 7, .field_section = &.{ 0x00, 0x00, 0x10 } } } },
        .{ .frame = .{ .push_promise = .{ .push_id = types.max_varint, .field_section = "" } } },
        .{ .frame = .{ .goaway = 0 } },
        .{ .frame = .{ .goaway = types.max_varint } },
        .{ .frame = .{ .max_push_id = 0 } },
        .{ .frame = .{ .max_push_id = types.max_varint } },
        .{ .frame = .{ .unknown = .{ .frame_type = 0x21, .payload = "padding" } } },
        .{ .frame = .{ .unknown = .{ .frame_type = 0x1f * 7 + 0x21, .payload = "" } } },
    };
    var buf: [256]u8 = undefined;
    for (cases) |c| {
        const n = try encode(&buf, c.frame);
        try std.testing.expectEqual(n, try encodedLen(c.frame));
        var pos: usize = 0;
        const decoded = try decode(buf[0..n], &pos);
        try std.testing.expectEqual(n, pos);
        switch (c.frame) {
            .data => |payload| try std.testing.expectEqualStrings(payload, decoded.data),
            .headers => |payload| try std.testing.expectEqualStrings(payload, decoded.headers),
            .cancel_push => |id| try std.testing.expectEqual(id, decoded.cancel_push),
            .settings => |settings| {
                try std.testing.expectEqual(settings.max_field_section_size, decoded.settings.max_field_section_size);
                try std.testing.expectEqual(settings.qpack_max_table_capacity, decoded.settings.qpack_max_table_capacity);
                try std.testing.expectEqual(settings.qpack_blocked_streams, decoded.settings.qpack_blocked_streams);
            },
            .push_promise => |promise| {
                try std.testing.expectEqual(promise.push_id, decoded.push_promise.push_id);
                try std.testing.expectEqualStrings(promise.field_section, decoded.push_promise.field_section);
            },
            .goaway => |id| try std.testing.expectEqual(id, decoded.goaway),
            .max_push_id => |id| try std.testing.expectEqual(id, decoded.max_push_id),
            .unknown => |unknown| {
                try std.testing.expectEqual(unknown.frame_type, decoded.unknown.frame_type);
                try std.testing.expectEqualStrings(unknown.payload, decoded.unknown.payload);
            },
        }
    }
}

test "settings duplicates forbidden ids and unknown preservation" {
    var pos: usize = 0;
    const dup = [_]u8{ SETTINGS, 0x04, 0x01, 0x05, 0x01, 0x06 };
    try std.testing.expectError(error.InvalidFrame, decode(&dup, &pos));
    try std.testing.expectEqual(@as(usize, 0), pos);
    const dup_unknown = [_]u8{ SETTINGS, 0x04, 0x21, 0x01, 0x21, 0x02 };
    try std.testing.expectError(error.InvalidFrame, decode(&dup_unknown, &pos));
    var id: u8 = 0x02;
    while (id <= 0x05) : (id += 1) {
        const bad = [_]u8{ SETTINGS, 0x02, id, 0x00 };
        try std.testing.expectError(error.InvalidFrame, decode(&bad, &pos));
    }
    const with_unknown = [_]u8{ SETTINGS, 0x07, 0x01, 0x0a, 0x21, 0x2a, 0x06, 0x40, 0x40 };
    const decoded = try decode(&with_unknown, &pos);
    try std.testing.expectEqual(@as(usize, with_unknown.len), pos);
    try std.testing.expectEqual(@as(?u64, 10), decoded.settings.qpack_max_table_capacity);
    try std.testing.expectEqual(@as(?u64, 64), decoded.settings.max_field_section_size);
    var buf: [32]u8 = undefined;
    const n = try encode(&buf, decoded);
    try std.testing.expectEqualSlices(u8, &with_unknown, buf[0..n]);
}

test "settings mutation reflected while unknown preserved" {
    const original = [_]u8{ SETTINGS, 0x09, 0x01, 0x0a, 0x21, 0x2a, 0x06, 0x40, 0x40, 0x07, 0x05 };
    var pos: usize = 0;
    const decoded = try decode(&original, &pos);
    try std.testing.expectEqual(original.len, pos);
    var settings = decoded.settings;
    settings.max_field_section_size = 128;
    var buf: [32]u8 = undefined;
    const frame: Frame = .{ .settings = settings };
    const n = try encode(&buf, frame);
    try std.testing.expectEqual(n, try encodedLen(frame));
    const expected = [_]u8{ SETTINGS, 0x09, 0x01, 0x0a, 0x21, 0x2a, 0x06, 0x40, 0x80, 0x07, 0x05 };
    try std.testing.expectEqualSlices(u8, &expected, buf[0..n]);
    var p2: usize = 0;
    const again = try decode(buf[0..n], &p2);
    try std.testing.expectEqual(@as(?u64, 128), again.settings.max_field_section_size);
    try std.testing.expectEqual(@as(?u64, 10), again.settings.qpack_max_table_capacity);
    try std.testing.expectEqual(@as(?u64, 5), again.settings.qpack_blocked_streams);
    settings.max_field_section_size = 16384;
    const grown: Frame = .{ .settings = settings };
    const m = try encode(&buf, grown);
    try std.testing.expectEqual(m, try encodedLen(grown));
    const expected_grown = [_]u8{ SETTINGS, 0x0b, 0x01, 0x0a, 0x21, 0x2a, 0x06, 0x80, 0x00, 0x40, 0x00, 0x07, 0x05 };
    try std.testing.expectEqualSlices(u8, &expected_grown, buf[0..m]);
    var p3: usize = 0;
    const recovered = try decode(buf[0..m], &p3);
    try std.testing.expectEqual(@as(?u64, 16384), recovered.settings.max_field_section_size);
    const unknown_only = [_]u8{ SETTINGS, 0x02, 0x21, 0x2a };
    pos = 0;
    var with_unknown = (try decode(&unknown_only, &pos)).settings;
    with_unknown.qpack_blocked_streams = 5;
    const added: Frame = .{ .settings = with_unknown };
    const a = try encode(&buf, added);
    try std.testing.expectEqual(a, try encodedLen(added));
    const expected_added = [_]u8{ SETTINGS, 0x04, 0x21, 0x2a, 0x07, 0x05 };
    try std.testing.expectEqualSlices(u8, &expected_added, buf[0..a]);
}

test "frame decode truncation overrun and buffer limits" {
    var pos: usize = 0;
    try std.testing.expectError(error.Truncated, decode(&.{}, &pos));
    try std.testing.expectError(error.Truncated, decode(&.{0x40}, &pos));
    try std.testing.expectError(error.Truncated, decode(&.{ 0x00, 0x40 }, &pos));
    try std.testing.expectError(error.Truncated, decode(&.{ 0x00, 0x05, 0x01, 0x02 }, &pos));
    try std.testing.expectError(error.Truncated, decode(&.{ 0x00, 0x80, 0x00, 0x00, 0x05, 0x01 }, &pos));
    try std.testing.expectEqual(@as(usize, 0), pos);
    try std.testing.expectError(error.Truncated, decode(&.{ CANCEL_PUSH, 0x00 }, &pos));
    try std.testing.expectError(error.Truncated, decode(&.{ PUSH_PROMISE, 0x00 }, &pos));
    try std.testing.expectError(error.InvalidFrame, decode(&.{ CANCEL_PUSH, 0x02, 0x01, 0x02 }, &pos));
    var small: [1]u8 = undefined;
    try std.testing.expectError(error.Truncated, encode(&small, .{ .data = "abc" }));
    try std.testing.expectError(error.Truncated, encode(&.{}, .{ .data = "" }));
    var buf: [64]u8 = undefined;
    const first = try encode(&buf, .{ .data = "a" });
    const second = try encode(buf[first..], .{ .max_push_id = 3 });
    var p: usize = 0;
    const f1 = try decode(buf[0 .. first + second], &p);
    const f2 = try decode(buf[0 .. first + second], &p);
    try std.testing.expectEqualStrings("a", f1.data);
    try std.testing.expectEqual(@as(u64, 3), f2.max_push_id);
    try std.testing.expectEqual(first + second, p);
}

test "varint boundaries in frames" {
    const values = [_]u64{ 0, 63, 64, 16383, 16384, (1 << 30) - 1, 1 << 30, types.max_varint };
    var buf: [64]u8 = undefined;
    for (values) |value| {
        const frames = [_]Frame{
            .{ .cancel_push = value },
            .{ .goaway = value },
            .{ .max_push_id = value },
            .{ .push_promise = .{ .push_id = value, .field_section = "" } },
        };
        for (frames) |frame| {
            const n = try encode(&buf, frame);
            try std.testing.expectEqual(n, try encodedLen(frame));
            var pos: usize = 0;
            const decoded = try decode(buf[0..n], &pos);
            try std.testing.expectEqual(n, pos);
            switch (frame) {
                .cancel_push => try std.testing.expectEqual(value, decoded.cancel_push),
                .goaway => try std.testing.expectEqual(value, decoded.goaway),
                .max_push_id => try std.testing.expectEqual(value, decoded.max_push_id),
                .push_promise => try std.testing.expectEqual(value, decoded.push_promise.push_id),
                else => unreachable,
            }
        }
    }
}
