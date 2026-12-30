const std = @import("std");
const types = @import("types.zig");
const varint = @import("varint.zig");

pub const Error = types.Error;
pub const ConnectionId = types.ConnectionId;
pub const StatelessResetToken = types.StatelessResetToken;

pub const AckRange = struct {
    smallest: u64,
    largest: u64,
};

pub const EcnCounts = struct {
    ect0: u64,
    ect1: u64,
    ecn_ce: u64,
};

pub const AckFrame = struct {
    largest_ack: u64,
    ack_delay: u64,
    first_ack_range: u64,
    range_count: u64,
    ecn_counts: ?EcnCounts = null,
    remaining: []const u8,

    pub fn firstRange(self: AckFrame) Error!AckRange {
        if (self.first_ack_range > self.largest_ack) return error.InvalidFrame;
        return .{
            .smallest = self.largest_ack - self.first_ack_range,
            .largest = self.largest_ack,
        };
    }

    pub fn iterator(self: AckFrame) Error!AckRangeIterator {
        return AckRangeIterator.init(self);
    }
};

pub const AckRangeIterator = struct {
    remaining: []const u8,
    pos: usize = 0,
    pairs_left: u64,
    prev_smallest: u64,

    pub fn init(ack: AckFrame) Error!AckRangeIterator {
        if (ack.first_ack_range > ack.largest_ack) return error.InvalidFrame;
        return .{
            .remaining = ack.remaining,
            .pairs_left = ack.range_count,
            .prev_smallest = ack.largest_ack - ack.first_ack_range,
        };
    }

    pub fn next(self: *AckRangeIterator) Error!?AckRange {
        if (self.pairs_left == 0) {
            if (self.pos != self.remaining.len) return error.InvalidFrame;
            return null;
        }
        var p = self.pos;
        const gap = try varint.decodeAt(self.remaining, &p);
        const range_len = try varint.decodeAt(self.remaining, &p);
        if (self.prev_smallest < 2 or gap > self.prev_smallest - 2) return error.InvalidFrame;
        const largest = self.prev_smallest - gap - 2;
        if (range_len > largest) return error.InvalidFrame;
        const smallest = largest - range_len;
        self.pos = p;
        self.pairs_left -= 1;
        self.prev_smallest = smallest;
        return .{ .smallest = smallest, .largest = largest };
    }
};

pub const ResetStream = struct {
    stream_id: u64,
    error_code: u64,
    final_size: u64,
};

pub const StopSending = struct {
    stream_id: u64,
    error_code: u64,
};

pub const Crypto = struct {
    offset: u64,
    data: []const u8,
};

pub const Stream = struct {
    stream_id: u64,
    offset: u64,
    data: []const u8,
    fin: bool,
};

pub const MaxStreamData = struct {
    stream_id: u64,
    max_stream_data: u64,
};

pub const MaxStreams = struct {
    bidi: bool,
    max_streams: u64,
};

pub const StreamsBlocked = struct {
    bidi: bool,
    max_streams: u64,
};

pub const StreamDataBlocked = struct {
    stream_id: u64,
    max_stream_data: u64,
};

pub const NewConnectionId = struct {
    sequence: u64,
    retire_prior_to: u64,
    cid: ConnectionId,
    reset_token: StatelessResetToken,
};

pub const ConnectionClose = struct {
    error_code: u64,
    frame_type: ?u64 = null,
    reason: []const u8 = &.{},
    is_application: bool = false,
};

pub const Frame = union(enum) {
    padding: u64,
    ping: void,
    ack: AckFrame,
    reset_stream: ResetStream,
    stop_sending: StopSending,
    crypto: Crypto,
    new_token: []const u8,
    stream: Stream,
    max_data: u64,
    max_stream_data: MaxStreamData,
    max_streams: MaxStreams,
    data_blocked: u64,
    stream_data_blocked: StreamDataBlocked,
    streams_blocked: StreamsBlocked,
    new_connection_id: NewConnectionId,
    retire_connection_id: u64,
    path_challenge: [8]u8,
    path_response: [8]u8,
    connection_close: ConnectionClose,
    handshake_done: void,
};

fn takeBytes(bytes: []const u8, p: *usize, length: u64) Error![]const u8 {
    const n = std.math.cast(usize, length) orelse return error.Truncated;
    if (n > bytes.len - p.*) return error.Truncated;
    const out = bytes[p.* .. p.* + n];
    p.* += n;
    return out;
}

fn takeArray(comptime n: usize, bytes: []const u8, p: *usize) Error![n]u8 {
    const s = try takeBytes(bytes, p, n);
    return s[0..n].*;
}

fn checkStreamId(id: u64) Error!void {
    if (id > types.max_varint) return error.StreamIdError;
}

fn checkCidLen(len: u8) Error!void {
    if (len == 0 or len > types.max_cid_len) return error.InvalidFrame;
}

const max_streams_limit: u64 = 1 << 60;

fn checkOffsetLen(offset: u64, len: usize) Error!void {
    const data_len = std.math.cast(u64, len) orelse return error.InvalidFrame;
    if (data_len > types.max_varint or offset > types.max_varint - data_len) return error.InvalidFrame;
}

fn checkMaxStreams(value: u64) Error!void {
    if (value > max_streams_limit) return error.InvalidFrame;
}

fn decodeAck(bytes: []const u8, p: *usize, has_ecn: bool) Error!AckFrame {
    const largest_ack = try varint.decodeAt(bytes, p);
    const ack_delay = try varint.decodeAt(bytes, p);
    const range_count = try varint.decodeAt(bytes, p);
    const first_ack_range = try varint.decodeAt(bytes, p);
    const ranges_start = p.*;
    const available_pairs: u64 = @intCast((bytes.len - p.*) / 2);
    if (range_count > available_pairs) return error.Truncated;
    var i: u64 = 0;
    while (i < range_count) : (i += 1) {
        _ = try varint.decodeAt(bytes, p);
        _ = try varint.decodeAt(bytes, p);
    }
    const remaining = bytes[ranges_start..p.*];
    var ecn_counts: ?EcnCounts = null;
    if (has_ecn) {
        ecn_counts = .{
            .ect0 = try varint.decodeAt(bytes, p),
            .ect1 = try varint.decodeAt(bytes, p),
            .ecn_ce = try varint.decodeAt(bytes, p),
        };
    }
    const ack = AckFrame{
        .largest_ack = largest_ack,
        .ack_delay = ack_delay,
        .first_ack_range = first_ack_range,
        .range_count = range_count,
        .ecn_counts = ecn_counts,
        .remaining = remaining,
    };
    var it = try AckRangeIterator.init(ack);
    while (try it.next()) |_| {}
    return ack;
}

pub fn decode(bytes: []const u8, pos: *usize) Error!Frame {
    if (pos.* >= bytes.len) return error.Truncated;
    var p = pos.*;
    const frame_type = bytes[p];
    p += 1;
    const frame: Frame = switch (frame_type) {
        0x00 => blk: {
            const start = p - 1;
            while (p < bytes.len and bytes[p] == 0) : (p += 1) {}
            break :blk .{ .padding = @intCast(p - start) };
        },
        0x01 => .ping,
        0x02, 0x03 => blk: {
            const ack = try decodeAck(bytes, &p, frame_type == 0x03);
            break :blk .{ .ack = ack };
        },
        0x04 => .{ .reset_stream = .{
            .stream_id = try varint.decodeAt(bytes, &p),
            .error_code = try varint.decodeAt(bytes, &p),
            .final_size = try varint.decodeAt(bytes, &p),
        } },
        0x05 => .{ .stop_sending = .{
            .stream_id = try varint.decodeAt(bytes, &p),
            .error_code = try varint.decodeAt(bytes, &p),
        } },
        0x06 => blk: {
            const offset = try varint.decodeAt(bytes, &p);
            const length = try varint.decodeAt(bytes, &p);
            const data = try takeBytes(bytes, &p, length);
            try checkOffsetLen(offset, data.len);
            break :blk .{ .crypto = .{ .offset = offset, .data = data } };
        },
        0x07 => blk: {
            const length = try varint.decodeAt(bytes, &p);
            if (length == 0) return error.InvalidFrame;
            const token = try takeBytes(bytes, &p, length);
            break :blk .{ .new_token = token };
        },
        0x08...0x0f => blk: {
            const stream_id = try varint.decodeAt(bytes, &p);
            const has_offset = (frame_type & 0x04) != 0;
            const has_len = (frame_type & 0x02) != 0;
            const fin = (frame_type & 0x01) != 0;
            const offset = if (has_offset) try varint.decodeAt(bytes, &p) else 0;
            const data = if (has_len) blk2: {
                const length = try varint.decodeAt(bytes, &p);
                break :blk2 try takeBytes(bytes, &p, length);
            } else bytes[p..];
            if (!has_len) p = bytes.len;
            try checkOffsetLen(offset, data.len);
            break :blk .{ .stream = .{ .stream_id = stream_id, .offset = offset, .data = data, .fin = fin } };
        },
        0x10 => .{ .max_data = try varint.decodeAt(bytes, &p) },
        0x11 => .{ .max_stream_data = .{
            .stream_id = try varint.decodeAt(bytes, &p),
            .max_stream_data = try varint.decodeAt(bytes, &p),
        } },
        0x12, 0x13 => blk: {
            const value = try varint.decodeAt(bytes, &p);
            try checkMaxStreams(value);
            break :blk .{ .max_streams = .{
                .bidi = frame_type == 0x12,
                .max_streams = value,
            } };
        },
        0x14 => .{ .data_blocked = try varint.decodeAt(bytes, &p) },
        0x15 => .{ .stream_data_blocked = .{
            .stream_id = try varint.decodeAt(bytes, &p),
            .max_stream_data = try varint.decodeAt(bytes, &p),
        } },
        0x16, 0x17 => blk: {
            const value = try varint.decodeAt(bytes, &p);
            try checkMaxStreams(value);
            break :blk .{ .streams_blocked = .{
                .bidi = frame_type == 0x16,
                .max_streams = value,
            } };
        },
        0x18 => blk: {
            const sequence = try varint.decodeAt(bytes, &p);
            const retire_prior_to = try varint.decodeAt(bytes, &p);
            if (retire_prior_to > sequence) return error.InvalidFrame;
            if (p >= bytes.len) return error.Truncated;
            const cid_len = bytes[p];
            p += 1;
            try checkCidLen(cid_len);
            const cid_bytes = try takeBytes(bytes, &p, cid_len);
            const token = try takeArray(16, bytes, &p);
            var cid = ConnectionId{};
            cid.len = cid_len;
            @memcpy(cid.bytes[0..@as(usize, cid_len)], cid_bytes);
            break :blk .{ .new_connection_id = .{
                .sequence = sequence,
                .retire_prior_to = retire_prior_to,
                .cid = cid,
                .reset_token = token,
            } };
        },
        0x19 => .{ .retire_connection_id = try varint.decodeAt(bytes, &p) },
        0x1a => .{ .path_challenge = try takeArray(8, bytes, &p) },
        0x1b => .{ .path_response = try takeArray(8, bytes, &p) },
        0x1c => blk: {
            const error_code = try varint.decodeAt(bytes, &p);
            const frame_type_val = try varint.decodeAt(bytes, &p);
            const reason_len = try varint.decodeAt(bytes, &p);
            const reason = try takeBytes(bytes, &p, reason_len);
            break :blk .{ .connection_close = .{
                .error_code = error_code,
                .frame_type = frame_type_val,
                .reason = reason,
                .is_application = false,
            } };
        },
        0x1d => blk: {
            const error_code = try varint.decodeAt(bytes, &p);
            const reason_len = try varint.decodeAt(bytes, &p);
            const reason = try takeBytes(bytes, &p, reason_len);
            break :blk .{ .connection_close = .{
                .error_code = error_code,
                .frame_type = null,
                .reason = reason,
                .is_application = true,
            } };
        },
        0x1e => .handshake_done,
        else => return error.UnsupportedFrame,
    };
    pos.* = p;
    return frame;
}

fn writeVarint(out: []u8, p: *usize, value: u64) Error!void {
    const n = try varint.encode(out[p.*..], value);
    p.* += n;
}

fn writeBytes(out: []u8, p: *usize, data: []const u8) void {
    @memcpy(out[p.* .. p.* + data.len], data);
    p.* += data.len;
}

fn writeByte(out: []u8, p: *usize, byte: u8) void {
    out[p.*] = byte;
    p.* += 1;
}

pub fn encodedLen(frame: Frame) Error!usize {
    return switch (frame) {
        .padding => |n| blk: {
            if (n == 0) return error.FrameEncodingError;
            const len = std.math.cast(usize, n) orelse return error.FrameEncodingError;
            break :blk len;
        },
        .ping, .handshake_done => 1,
        .ack => |ack| blk: {
            var it = try AckRangeIterator.init(ack);
            while (try it.next()) |_| {}
            var total: usize = 1 + ack.remaining.len;
            total += try varint.encodedLen(ack.largest_ack);
            total += try varint.encodedLen(ack.ack_delay);
            total += try varint.encodedLen(ack.range_count);
            total += try varint.encodedLen(ack.first_ack_range);
            if (ack.ecn_counts) |ecn| {
                total += try varint.encodedLen(ecn.ect0);
                total += try varint.encodedLen(ecn.ect1);
                total += try varint.encodedLen(ecn.ecn_ce);
            }
            break :blk total;
        },
        .reset_stream => |f| blk: {
            try checkStreamId(f.stream_id);
            break :blk 1 + try varint.encodedLen(f.stream_id) + try varint.encodedLen(f.error_code) + try varint.encodedLen(f.final_size);
        },
        .stop_sending => |f| blk: {
            try checkStreamId(f.stream_id);
            break :blk 1 + try varint.encodedLen(f.stream_id) + try varint.encodedLen(f.error_code);
        },
        .crypto => |f| blk: {
            try checkOffsetLen(f.offset, f.data.len);
            break :blk 1 + try varint.encodedLen(f.offset) + try varint.encodedLen(@intCast(f.data.len)) + f.data.len;
        },
        .new_token => |token| blk: {
            if (token.len == 0) return error.InvalidFrame;
            break :blk 1 + try varint.encodedLen(@intCast(token.len)) + token.len;
        },
        .stream => |f| blk: {
            try checkStreamId(f.stream_id);
            try checkOffsetLen(f.offset, f.data.len);
            var total: usize = 1 + try varint.encodedLen(f.stream_id) + try varint.encodedLen(@intCast(f.data.len)) + f.data.len;
            if (f.offset != 0) total += try varint.encodedLen(f.offset);
            break :blk total;
        },
        .max_data => |v| 1 + try varint.encodedLen(v),
        .max_stream_data => |f| blk: {
            try checkStreamId(f.stream_id);
            break :blk 1 + try varint.encodedLen(f.stream_id) + try varint.encodedLen(f.max_stream_data);
        },
        .max_streams => |f| blk: {
            try checkMaxStreams(f.max_streams);
            break :blk 1 + try varint.encodedLen(f.max_streams);
        },
        .data_blocked => |v| 1 + try varint.encodedLen(v),
        .stream_data_blocked => |f| blk: {
            try checkStreamId(f.stream_id);
            break :blk 1 + try varint.encodedLen(f.stream_id) + try varint.encodedLen(f.max_stream_data);
        },
        .streams_blocked => |f| blk: {
            try checkMaxStreams(f.max_streams);
            break :blk 1 + try varint.encodedLen(f.max_streams);
        },
        .new_connection_id => |f| blk: {
            try checkCidLen(f.cid.len);
            if (f.retire_prior_to > f.sequence) return error.InvalidFrame;
            break :blk 1 + try varint.encodedLen(f.sequence) + try varint.encodedLen(f.retire_prior_to) + 1 + @as(usize, f.cid.len) + 16;
        },
        .retire_connection_id => |v| 1 + try varint.encodedLen(v),
        .path_challenge, .path_response => 9,
        .connection_close => |f| blk: {
            if (f.is_application and f.frame_type != null) return error.FrameEncodingError;
            var total: usize = 1 + try varint.encodedLen(f.error_code) + try varint.encodedLen(@intCast(f.reason.len)) + f.reason.len;
            if (!f.is_application) {
                const ft = f.frame_type orelse return error.FrameEncodingError;
                total += try varint.encodedLen(ft);
            }
            break :blk total;
        },
    };
}

pub fn encode(out: []u8, frame: Frame) Error!usize {
    const total = try encodedLen(frame);
    if (out.len < total) return error.Truncated;
    var p: usize = 0;
    switch (frame) {
        .padding => |n| {
            const len: usize = @intCast(n);
            @memset(out[0..len], 0);
            p = len;
        },
        .ping => writeByte(out, &p, 0x01),
        .ack => |ack| {
            writeByte(out, &p, if (ack.ecn_counts != null) 0x03 else 0x02);
            try writeVarint(out, &p, ack.largest_ack);
            try writeVarint(out, &p, ack.ack_delay);
            try writeVarint(out, &p, ack.range_count);
            try writeVarint(out, &p, ack.first_ack_range);
            writeBytes(out, &p, ack.remaining);
            if (ack.ecn_counts) |ecn| {
                try writeVarint(out, &p, ecn.ect0);
                try writeVarint(out, &p, ecn.ect1);
                try writeVarint(out, &p, ecn.ecn_ce);
            }
        },
        .reset_stream => |f| {
            writeByte(out, &p, 0x04);
            try writeVarint(out, &p, f.stream_id);
            try writeVarint(out, &p, f.error_code);
            try writeVarint(out, &p, f.final_size);
        },
        .stop_sending => |f| {
            writeByte(out, &p, 0x05);
            try writeVarint(out, &p, f.stream_id);
            try writeVarint(out, &p, f.error_code);
        },
        .crypto => |f| {
            writeByte(out, &p, 0x06);
            try writeVarint(out, &p, f.offset);
            try writeVarint(out, &p, @intCast(f.data.len));
            writeBytes(out, &p, f.data);
        },
        .new_token => |token| {
            writeByte(out, &p, 0x07);
            try writeVarint(out, &p, @intCast(token.len));
            writeBytes(out, &p, token);
        },
        .stream => |f| {
            var kind: u8 = 0x0a;
            if (f.offset != 0) kind |= 0x04;
            if (f.fin) kind |= 0x01;
            writeByte(out, &p, kind);
            try writeVarint(out, &p, f.stream_id);
            if (f.offset != 0) try writeVarint(out, &p, f.offset);
            try writeVarint(out, &p, @intCast(f.data.len));
            writeBytes(out, &p, f.data);
        },
        .max_data => |v| {
            writeByte(out, &p, 0x10);
            try writeVarint(out, &p, v);
        },
        .max_stream_data => |f| {
            writeByte(out, &p, 0x11);
            try writeVarint(out, &p, f.stream_id);
            try writeVarint(out, &p, f.max_stream_data);
        },
        .max_streams => |f| {
            writeByte(out, &p, if (f.bidi) 0x12 else 0x13);
            try writeVarint(out, &p, f.max_streams);
        },
        .data_blocked => |v| {
            writeByte(out, &p, 0x14);
            try writeVarint(out, &p, v);
        },
        .stream_data_blocked => |f| {
            writeByte(out, &p, 0x15);
            try writeVarint(out, &p, f.stream_id);
            try writeVarint(out, &p, f.max_stream_data);
        },
        .streams_blocked => |f| {
            writeByte(out, &p, if (f.bidi) 0x16 else 0x17);
            try writeVarint(out, &p, f.max_streams);
        },
        .new_connection_id => |f| {
            writeByte(out, &p, 0x18);
            try writeVarint(out, &p, f.sequence);
            try writeVarint(out, &p, f.retire_prior_to);
            writeByte(out, &p, f.cid.len);
            writeBytes(out, &p, f.cid.slice());
            writeBytes(out, &p, f.reset_token[0..]);
        },
        .retire_connection_id => |v| {
            writeByte(out, &p, 0x19);
            try writeVarint(out, &p, v);
        },
        .path_challenge => |path| {
            writeByte(out, &p, 0x1a);
            writeBytes(out, &p, path[0..]);
        },
        .path_response => |path| {
            writeByte(out, &p, 0x1b);
            writeBytes(out, &p, path[0..]);
        },
        .connection_close => |f| {
            writeByte(out, &p, if (f.is_application) 0x1d else 0x1c);
            try writeVarint(out, &p, f.error_code);
            if (!f.is_application) try writeVarint(out, &p, f.frame_type.?);
            try writeVarint(out, &p, @intCast(f.reason.len));
            writeBytes(out, &p, f.reason);
        },
        .handshake_done => writeByte(out, &p, 0x1e),
    }
    std.debug.assert(p == total);
    return p;
}

fn expectFrameEqual(expected: Frame, actual: Frame) !void {
    try std.testing.expectEqual(std.meta.activeTag(expected), std.meta.activeTag(actual));
    switch (expected) {
        .padding => |v| try std.testing.expectEqual(v, actual.padding),
        .ping => {},
        .ack => |a| {
            const b = actual.ack;
            try std.testing.expectEqual(a.largest_ack, b.largest_ack);
            try std.testing.expectEqual(a.ack_delay, b.ack_delay);
            try std.testing.expectEqual(a.first_ack_range, b.first_ack_range);
            try std.testing.expectEqual(a.range_count, b.range_count);
            try std.testing.expectEqual(a.ecn_counts == null, b.ecn_counts == null);
            if (a.ecn_counts) |ea| {
                const eb = b.ecn_counts.?;
                try std.testing.expectEqual(ea.ect0, eb.ect0);
                try std.testing.expectEqual(ea.ect1, eb.ect1);
                try std.testing.expectEqual(ea.ecn_ce, eb.ecn_ce);
            }
            try std.testing.expectEqualSlices(u8, a.remaining, b.remaining);
        },
        .reset_stream => |a| {
            const b = actual.reset_stream;
            try std.testing.expectEqual(a.stream_id, b.stream_id);
            try std.testing.expectEqual(a.error_code, b.error_code);
            try std.testing.expectEqual(a.final_size, b.final_size);
        },
        .stop_sending => |a| {
            const b = actual.stop_sending;
            try std.testing.expectEqual(a.stream_id, b.stream_id);
            try std.testing.expectEqual(a.error_code, b.error_code);
        },
        .crypto => |a| {
            const b = actual.crypto;
            try std.testing.expectEqual(a.offset, b.offset);
            try std.testing.expectEqualSlices(u8, a.data, b.data);
        },
        .new_token => |a| {
            const b = actual.new_token;
            try std.testing.expectEqualSlices(u8, a, b);
        },
        .stream => |a| {
            const b = actual.stream;
            try std.testing.expectEqual(a.stream_id, b.stream_id);
            try std.testing.expectEqual(a.offset, b.offset);
            try std.testing.expectEqualSlices(u8, a.data, b.data);
            try std.testing.expectEqual(a.fin, b.fin);
        },
        .max_data => |v| try std.testing.expectEqual(v, actual.max_data),
        .max_stream_data => |a| {
            const b = actual.max_stream_data;
            try std.testing.expectEqual(a.stream_id, b.stream_id);
            try std.testing.expectEqual(a.max_stream_data, b.max_stream_data);
        },
        .max_streams => |a| {
            const b = actual.max_streams;
            try std.testing.expectEqual(a.bidi, b.bidi);
            try std.testing.expectEqual(a.max_streams, b.max_streams);
        },
        .data_blocked => |v| try std.testing.expectEqual(v, actual.data_blocked),
        .stream_data_blocked => |a| {
            const b = actual.stream_data_blocked;
            try std.testing.expectEqual(a.stream_id, b.stream_id);
            try std.testing.expectEqual(a.max_stream_data, b.max_stream_data);
        },
        .streams_blocked => |a| {
            const b = actual.streams_blocked;
            try std.testing.expectEqual(a.bidi, b.bidi);
            try std.testing.expectEqual(a.max_streams, b.max_streams);
        },
        .new_connection_id => |a| {
            const b = actual.new_connection_id;
            try std.testing.expectEqual(a.sequence, b.sequence);
            try std.testing.expectEqual(a.retire_prior_to, b.retire_prior_to);
            try std.testing.expect(a.cid.eql(&b.cid));
            try std.testing.expectEqualSlices(u8, a.reset_token[0..], b.reset_token[0..]);
        },
        .retire_connection_id => |v| try std.testing.expectEqual(v, actual.retire_connection_id),
        .path_challenge => |a| {
            const b = actual.path_challenge;
            try std.testing.expectEqualSlices(u8, a[0..], b[0..]);
        },
        .path_response => |a| {
            const b = actual.path_response;
            try std.testing.expectEqualSlices(u8, a[0..], b[0..]);
        },
        .connection_close => |a| {
            const b = actual.connection_close;
            try std.testing.expectEqual(a.error_code, b.error_code);
            try std.testing.expectEqual(a.frame_type == null, b.frame_type == null);
            if (a.frame_type) |ft| try std.testing.expectEqual(ft, b.frame_type.?);
            try std.testing.expectEqualSlices(u8, a.reason, b.reason);
            try std.testing.expectEqual(a.is_application, b.is_application);
        },
        .handshake_done => {},
    }
}

fn roundTrip(frame: Frame) !void {
    var buf: [4096]u8 = undefined;
    const len = try encodedLen(frame);
    try std.testing.expect(len <= buf.len);
    const written = try encode(&buf, frame);
    try std.testing.expectEqual(len, written);
    var pos: usize = 0;
    const decoded = try decode(buf[0..written], &pos);
    try std.testing.expectEqual(written, pos);
    try expectFrameEqual(frame, decoded);
}

fn expectGolden(frame: Frame, bytes: []const u8) !void {
    try std.testing.expectEqual(bytes.len, try encodedLen(frame));
    var out: [64]u8 = undefined;
    try std.testing.expect(bytes.len <= out.len);
    const written = try encode(&out, frame);
    try std.testing.expectEqual(bytes.len, written);
    try std.testing.expectEqualSlices(u8, bytes, out[0..written]);
    var pos: usize = 0;
    const decoded = try decode(bytes, &pos);
    try std.testing.expectEqual(bytes.len, pos);
    try expectFrameEqual(frame, decoded);
}

test "frame round trips" {
    try roundTrip(.{ .padding = 1 });
    try roundTrip(.{ .padding = 5 });
    try roundTrip(.ping);
    try roundTrip(.handshake_done);
    try roundTrip(.{ .ack = .{ .largest_ack = 100, .ack_delay = 42, .first_ack_range = 10, .range_count = 0, .remaining = &.{} } });
    try roundTrip(.{ .ack = .{ .largest_ack = 100, .ack_delay = 42, .first_ack_range = 10, .range_count = 1, .remaining = &[_]u8{ 0x00, 0x05 } } });
    try roundTrip(.{ .ack = .{ .largest_ack = 100, .ack_delay = 42, .first_ack_range = 0, .range_count = 2, .remaining = &[_]u8{ 0x01, 0x02, 0x00, 0x00 } } });
    try roundTrip(.{ .ack = .{ .largest_ack = 100, .ack_delay = 42, .first_ack_range = 0, .range_count = 1, .remaining = &[_]u8{ 0x00, 0x00 }, .ecn_counts = .{ .ect0 = 1, .ect1 = 2, .ecn_ce = 3 } } });
    try roundTrip(.{ .reset_stream = .{ .stream_id = 4, .error_code = 7, .final_size = 100 } });
    try roundTrip(.{ .stop_sending = .{ .stream_id = 8, .error_code = 9 } });
    try roundTrip(.{ .crypto = .{ .offset = 0, .data = "hello" } });
    try roundTrip(.{ .crypto = .{ .offset = 1200, .data = "world" } });
    try roundTrip(.{ .new_token = "token" });
    try roundTrip(.{ .stream = .{ .stream_id = 4, .offset = 0, .data = "abc", .fin = false } });
    try roundTrip(.{ .stream = .{ .stream_id = 4, .offset = 0, .data = "abc", .fin = true } });
    try roundTrip(.{ .stream = .{ .stream_id = 4, .offset = 10, .data = "abc", .fin = false } });
    try roundTrip(.{ .stream = .{ .stream_id = 4, .offset = 10, .data = "abc", .fin = true } });
    try roundTrip(.{ .max_data = 12345 });
    try roundTrip(.{ .max_stream_data = .{ .stream_id = 4, .max_stream_data = 555 } });
    try roundTrip(.{ .max_streams = .{ .bidi = true, .max_streams = 8 } });
    try roundTrip(.{ .max_streams = .{ .bidi = false, .max_streams = 8 } });
    try roundTrip(.{ .data_blocked = 777 });
    try roundTrip(.{ .stream_data_blocked = .{ .stream_id = 12, .max_stream_data = 888 } });
    try roundTrip(.{ .streams_blocked = .{ .bidi = true, .max_streams = 16 } });
    try roundTrip(.{ .streams_blocked = .{ .bidi = false, .max_streams = 16 } });
    const cid = try ConnectionId.init("cid1");
    try roundTrip(.{ .new_connection_id = .{ .sequence = 3, .retire_prior_to = 1, .cid = cid, .reset_token = @as(StatelessResetToken, @splat(0x5a)) } });
    try roundTrip(.{ .retire_connection_id = 5 });
    try roundTrip(.{ .path_challenge = [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22 } });
    try roundTrip(.{ .path_response = @as([8]u8, @splat(0xab)) });
    try roundTrip(.{ .connection_close = .{ .error_code = 0x0a, .frame_type = 0x06, .reason = "bad", .is_application = false } });
    try roundTrip(.{ .connection_close = .{ .error_code = 7, .frame_type = null, .reason = "nope", .is_application = true } });
}

test "frame max values round trip" {
    const max = types.max_varint;
    try roundTrip(.{ .max_data = max });
    try roundTrip(.{ .data_blocked = max });
    try roundTrip(.{ .retire_connection_id = max });
    try roundTrip(.{ .max_stream_data = .{ .stream_id = max, .max_stream_data = max } });
    try roundTrip(.{ .stream_data_blocked = .{ .stream_id = max, .max_stream_data = max } });
    try roundTrip(.{ .max_streams = .{ .bidi = true, .max_streams = max_streams_limit } });
    try roundTrip(.{ .streams_blocked = .{ .bidi = false, .max_streams = max_streams_limit } });
    try roundTrip(.{ .reset_stream = .{ .stream_id = max, .error_code = max, .final_size = max } });
    try roundTrip(.{ .stop_sending = .{ .stream_id = max, .error_code = max } });
    try roundTrip(.{ .crypto = .{ .offset = max, .data = "" } });
    try roundTrip(.{ .crypto = .{ .offset = max - 1, .data = "a" } });
    try roundTrip(.{ .stream = .{ .stream_id = max, .offset = max, .data = "", .fin = true } });
    try roundTrip(.{ .stream = .{ .stream_id = max, .offset = max - 1, .data = "a", .fin = true } });
    try roundTrip(.{ .ack = .{ .largest_ack = max, .ack_delay = max, .first_ack_range = max, .range_count = 0, .remaining = &.{} } });
    const cid = try ConnectionId.init("0123456789abcdefghij");
    try roundTrip(.{ .new_connection_id = .{ .sequence = max, .retire_prior_to = max, .cid = cid, .reset_token = @as(StatelessResetToken, @splat(0xff)) } });
    try roundTrip(.{ .connection_close = .{ .error_code = max, .frame_type = max, .reason = "", .is_application = false } });
    try roundTrip(.{ .connection_close = .{ .error_code = max, .frame_type = null, .reason = "", .is_application = true } });
}

test "frame golden vectors" {
    try expectGolden(
        .{ .ack = .{ .largest_ack = 100, .ack_delay = 42, .first_ack_range = 10, .range_count = 0, .remaining = &.{} } },
        &[_]u8{ 0x02, 0x40, 0x64, 0x2a, 0x00, 0x0a },
    );
    try expectGolden(
        .{ .stream = .{ .stream_id = 4, .offset = 1000, .data = "xy", .fin = true } },
        &[_]u8{ 0x0f, 0x04, 0x43, 0xe8, 0x02, 0x78, 0x79 },
    );
    try expectGolden(
        .{ .crypto = .{ .offset = 1200, .data = "world" } },
        &[_]u8{ 0x06, 0x44, 0xb0, 0x05, 0x77, 0x6f, 0x72, 0x6c, 0x64 },
    );
    try expectGolden(
        .{ .new_token = "token" },
        &[_]u8{ 0x07, 0x05, 0x74, 0x6f, 0x6b, 0x65, 0x6e },
    );
    const cid = try ConnectionId.init("cid1");
    try expectGolden(
        .{ .new_connection_id = .{
            .sequence = 3,
            .retire_prior_to = 1,
            .cid = cid,
            .reset_token = @as(StatelessResetToken, @splat(0x5a)),
        } },
        &[_]u8{
            0x18, 0x03, 0x01, 0x04, 0x63, 0x69, 0x64, 0x31,
            0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a,
            0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a,
        },
    );
    try expectGolden(
        .{ .connection_close = .{ .error_code = 0x0a, .frame_type = 0x06, .reason = "bad", .is_application = false } },
        &[_]u8{ 0x1c, 0x0a, 0x06, 0x03, 0x62, 0x61, 0x64 },
    );
    try expectGolden(
        .{ .connection_close = .{ .error_code = 7, .frame_type = null, .reason = "nope", .is_application = true } },
        &[_]u8{ 0x1d, 0x07, 0x04, 0x6e, 0x6f, 0x70, 0x65 },
    );
    try expectGolden(
        .{ .max_streams = .{ .bidi = true, .max_streams = max_streams_limit } },
        &[_]u8{ 0x12, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },
    );
    try expectGolden(
        .{ .streams_blocked = .{ .bidi = false, .max_streams = max_streams_limit } },
        &[_]u8{ 0x17, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },
    );
}

test "stream and crypto offset length limits" {
    var out: [64]u8 = undefined;
    const bad_stream_len = Frame{ .stream = .{ .stream_id = 4, .offset = types.max_varint, .data = "a", .fin = false } };
    try std.testing.expectError(error.InvalidFrame, encodedLen(bad_stream_len));
    try std.testing.expectError(error.InvalidFrame, encode(&out, bad_stream_len));
    const bad_stream_offset = Frame{ .stream = .{ .stream_id = 4, .offset = types.max_varint + 1, .data = "", .fin = false } };
    try std.testing.expectError(error.InvalidFrame, encodedLen(bad_stream_offset));
    try std.testing.expectError(error.InvalidFrame, encode(&out, bad_stream_offset));

    const bad_crypto_len = Frame{ .crypto = .{ .offset = types.max_varint, .data = "a" } };
    try std.testing.expectError(error.InvalidFrame, encodedLen(bad_crypto_len));
    try std.testing.expectError(error.InvalidFrame, encode(&out, bad_crypto_len));
    const bad_crypto_offset = Frame{ .crypto = .{ .offset = types.max_varint + 1, .data = "" } };
    try std.testing.expectError(error.InvalidFrame, encodedLen(bad_crypto_offset));
    try std.testing.expectError(error.InvalidFrame, encode(&out, bad_crypto_offset));

    const stream_len_bytes = [_]u8{
        0x0e, 0x04,
        0xff, 0xff,
        0xff, 0xff,
        0xff, 0xff,
        0xff, 0xff,
        0x01, 0x61,
    };
    var pos: usize = 0;
    try std.testing.expectError(error.InvalidFrame, decode(&stream_len_bytes, &pos));
    try std.testing.expectEqual(@as(usize, 0), pos);

    const stream_tail_bytes = [_]u8{
        0x0c, 0x04,
        0xff, 0xff,
        0xff, 0xff,
        0xff, 0xff,
        0xff, 0xff,
        0x61,
    };
    try std.testing.expectError(error.InvalidFrame, decode(&stream_tail_bytes, &pos));
    try std.testing.expectEqual(@as(usize, 0), pos);

    const stream_tail_boundary = [_]u8{
        0x0c, 0x04,
        0xff, 0xff,
        0xff, 0xff,
        0xff, 0xff,
        0xff, 0xfe,
        0x61,
    };
    const tail_frame = try decode(&stream_tail_boundary, &pos);
    try std.testing.expectEqual(@as(usize, stream_tail_boundary.len), pos);
    try std.testing.expectEqual(@as(u64, types.max_varint - 1), tail_frame.stream.offset);
    try std.testing.expectEqualSlices(u8, "a", tail_frame.stream.data);

    const crypto_bytes = [_]u8{
        0x06,
        0xff,
        0xff,
        0xff,
        0xff,
        0xff,
        0xff,
        0xff,
        0xff,
        0x01,
        0x61,
    };
    pos = 0;
    try std.testing.expectError(error.InvalidFrame, decode(&crypto_bytes, &pos));
    try std.testing.expectEqual(@as(usize, 0), pos);

    const crypto_boundary = [_]u8{
        0x06,
        0xff,
        0xff,
        0xff,
        0xff,
        0xff,
        0xff,
        0xff,
        0xfe,
        0x01,
        0x61,
    };
    const crypto_frame = try decode(&crypto_boundary, &pos);
    try std.testing.expectEqual(@as(usize, crypto_boundary.len), pos);
    try std.testing.expectEqual(@as(u64, types.max_varint - 1), crypto_frame.crypto.offset);
    try std.testing.expectEqualSlices(u8, "a", crypto_frame.crypto.data);
}

test "max streams rejects values above 2^60" {
    const boundary = [_]u8{ 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    const above = [_]u8{ 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 };
    for ([_]u8{ 0x12, 0x13, 0x16, 0x17 }) |frame_type| {
        var bytes: [9]u8 = undefined;
        bytes[0] = frame_type;
        @memcpy(bytes[1..], boundary[0..]);
        var pos: usize = 0;
        const frame = try decode(&bytes, &pos);
        try std.testing.expectEqual(@as(usize, bytes.len), pos);
        const value = switch (frame) {
            .max_streams => |f| f.max_streams,
            .streams_blocked => |f| f.max_streams,
            else => unreachable,
        };
        try std.testing.expectEqual(1 << 60, value);
        @memcpy(bytes[1..], above[0..]);
        pos = 0;
        try std.testing.expectError(error.InvalidFrame, decode(&bytes, &pos));
        try std.testing.expectEqual(@as(usize, 0), pos);
    }

    var out: [32]u8 = undefined;
    const bad_frames = [_]Frame{
        .{ .max_streams = .{ .bidi = true, .max_streams = (1 << 60) + 1 } },
        .{ .max_streams = .{ .bidi = false, .max_streams = (1 << 60) + 1 } },
        .{ .streams_blocked = .{ .bidi = true, .max_streams = (1 << 60) + 1 } },
        .{ .streams_blocked = .{ .bidi = false, .max_streams = (1 << 60) + 1 } },
    };
    for (bad_frames) |frame| {
        try std.testing.expectError(error.InvalidFrame, encodedLen(frame));
        try std.testing.expectError(error.InvalidFrame, encode(&out, frame));
    }
}

test "empty new token rejected" {
    var out: [16]u8 = undefined;
    try std.testing.expectError(error.InvalidFrame, encodedLen(.{ .new_token = "" }));
    try std.testing.expectError(error.InvalidFrame, encode(&out, .{ .new_token = "" }));
    var pos: usize = 0;
    try std.testing.expectError(error.InvalidFrame, decode(&[_]u8{ 0x07, 0x00 }, &pos));
    try std.testing.expectEqual(@as(usize, 0), pos);
    try std.testing.expectError(error.InvalidFrame, decode(&[_]u8{ 0x07, 0x40, 0x00 }, &pos));
    try std.testing.expectEqual(@as(usize, 0), pos);
}

test "new connection id retire prior to limit" {
    var out: [64]u8 = undefined;
    const cid = try ConnectionId.init("cid1");
    const bad = Frame{ .new_connection_id = .{
        .sequence = 1,
        .retire_prior_to = 2,
        .cid = cid,
        .reset_token = @as(StatelessResetToken, @splat(0)),
    } };
    try std.testing.expectError(error.InvalidFrame, encodedLen(bad));
    try std.testing.expectError(error.InvalidFrame, encode(&out, bad));

    const bytes = [_]u8{
        0x18, 0x01, 0x02, 0x04, 0x63, 0x69, 0x64, 0x31,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    };
    var pos: usize = 0;
    try std.testing.expectError(error.InvalidFrame, decode(&bytes, &pos));
    try std.testing.expectEqual(@as(usize, 0), pos);
}

test "application connection close rejects frame type" {
    var out: [32]u8 = undefined;
    const bad = Frame{ .connection_close = .{
        .error_code = 0,
        .frame_type = 0x01,
        .reason = "x",
        .is_application = true,
    } };
    try std.testing.expectError(error.FrameEncodingError, encodedLen(bad));
    try std.testing.expectError(error.FrameEncodingError, encode(&out, bad));
}

test "padding coalesces across consecutive zero bytes" {
    var pos: usize = 0;
    const first = try decode(&[_]u8{ 0x00, 0x00, 0x00, 0x00, 0x01 }, &pos);
    try std.testing.expectEqual(@as(u64, 4), first.padding);
    try std.testing.expectEqual(@as(usize, 4), pos);
    const second = try decode(&[_]u8{ 0x00, 0x00, 0x00, 0x00, 0x01 }, &pos);
    try std.testing.expect(second == .ping);
    try std.testing.expectEqual(@as(usize, 5), pos);
    var tail_pos: usize = 0;
    const tail = try decode(&[_]u8{ 0x00, 0x00, 0x00 }, &tail_pos);
    try std.testing.expectEqual(@as(u64, 3), tail.padding);
    try std.testing.expectEqual(@as(usize, 3), tail_pos);
}

test "stream flags decode all combinations" {
    var buf: [32]u8 = undefined;
    var flags: u8 = 0;
    while (flags < 8) : (flags += 1) {
        var p: usize = 0;
        buf[p] = 0x08 | flags;
        p += 1;
        p += try varint.encode(buf[p..], 4);
        if ((flags & 0x04) != 0) p += try varint.encode(buf[p..], 9);
        const data = "ab";
        if ((flags & 0x02) != 0) p += try varint.encode(buf[p..], data.len);
        @memcpy(buf[p .. p + data.len], data);
        p += data.len;
        var pos: usize = 0;
        const frame = try decode(buf[0..p], &pos);
        try std.testing.expectEqual(p, pos);
        const s = frame.stream;
        try std.testing.expectEqual(@as(u64, 4), s.stream_id);
        try std.testing.expectEqual(@as(u64, if ((flags & 0x04) != 0) 9 else 0), s.offset);
        try std.testing.expectEqualSlices(u8, data, s.data);
        try std.testing.expectEqual((flags & 0x01) != 0, s.fin);
    }
}

test "ack range iterator edge cases" {
    {
        const ack = AckFrame{ .largest_ack = 5, .ack_delay = 0, .first_ack_range = 6, .range_count = 0, .remaining = &.{} };
        try std.testing.expectError(error.InvalidFrame, AckRangeIterator.init(ack));
        try std.testing.expectError(error.InvalidFrame, ack.firstRange());
    }
    {
        const ack = AckFrame{ .largest_ack = 5, .ack_delay = 0, .first_ack_range = 2, .range_count = 0, .remaining = &[_]u8{ 0x00, 0x00 } };
        var it = try ack.iterator();
        try std.testing.expectError(error.InvalidFrame, it.next());
    }
    {
        const ack = AckFrame{ .largest_ack = 5, .ack_delay = 0, .first_ack_range = 5, .range_count = 1, .remaining = &[_]u8{ 0x00, 0x00 } };
        var it = try ack.iterator();
        try std.testing.expectError(error.InvalidFrame, it.next());
    }
    {
        const ack = AckFrame{ .largest_ack = 6, .ack_delay = 0, .first_ack_range = 5, .range_count = 1, .remaining = &[_]u8{ 0x00, 0x00 } };
        var it = try ack.iterator();
        try std.testing.expectError(error.InvalidFrame, it.next());
    }
    {
        const ack = AckFrame{ .largest_ack = 10, .ack_delay = 0, .first_ack_range = 5, .range_count = 1, .remaining = &[_]u8{ 0x00, 0x04 } };
        var it = try ack.iterator();
        try std.testing.expectError(error.InvalidFrame, it.next());
    }
    {
        const ack = AckFrame{ .largest_ack = 6, .ack_delay = 0, .first_ack_range = 3, .range_count = 1, .remaining = &[_]u8{ 0x02, 0x00 } };
        var it = try ack.iterator();
        try std.testing.expectError(error.InvalidFrame, it.next());
    }
    {
        const ack = AckFrame{ .largest_ack = 100, .ack_delay = 0, .first_ack_range = 10, .range_count = 2, .remaining = &[_]u8{ 0x00, 0x05 } };
        var it = try ack.iterator();
        const first = (try it.next()).?;
        try std.testing.expectEqual(@as(u64, 83), first.smallest);
        try std.testing.expectEqual(@as(u64, 88), first.largest);
        try std.testing.expectError(error.Truncated, it.next());
    }
    {
        const ack = AckFrame{ .largest_ack = 100, .ack_delay = 0, .first_ack_range = 0, .range_count = 2, .remaining = &[_]u8{ 0x01, 0x02, 0x00, 0x00 } };
        var it = try ack.iterator();
        const r1 = (try it.next()).?;
        try std.testing.expectEqual(@as(u64, 95), r1.smallest);
        try std.testing.expectEqual(@as(u64, 97), r1.largest);
        const r2 = (try it.next()).?;
        try std.testing.expectEqual(@as(u64, 93), r2.smallest);
        try std.testing.expectEqual(@as(u64, 93), r2.largest);
        try std.testing.expect((try it.next()) == null);
        const first_range = try ack.firstRange();
        try std.testing.expectEqual(@as(u64, 100), first_range.smallest);
        try std.testing.expectEqual(@as(u64, 100), first_range.largest);
    }
}

test "decode failures preserve position" {
    var pos: usize = 0;
    try std.testing.expectError(error.UnsupportedFrame, decode(&[_]u8{0x1f}, &pos));
    try std.testing.expectEqual(@as(usize, 0), pos);
    try std.testing.expectError(error.UnsupportedFrame, decode(&[_]u8{0xff}, &pos));
    try std.testing.expectEqual(@as(usize, 0), pos);

    pos = 1;
    try std.testing.expectError(error.UnsupportedFrame, decode(&[_]u8{ 0x01, 0x1f }, &pos));
    try std.testing.expectEqual(@as(usize, 1), pos);
    try std.testing.expectError(error.Truncated, decode(&[_]u8{ 0x01, 0x06, 0x00, 0x05, 0x01 }, &pos));
    try std.testing.expectEqual(@as(usize, 1), pos);
    const frame = try decode(&[_]u8{ 0x01, 0x02, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00 }, &pos);
    try std.testing.expectEqual(@as(u64, 3), frame.ack.largest_ack);
    try std.testing.expectEqual(@as(usize, 8), pos);
}

test "truncated and overrun frames reject" {
    const cases = [_][]const u8{
        &.{},
        &.{ 0x04, 0x01 },
        &.{ 0x05, 0x01 },
        &.{0x16},
        &.{ 0x02, 0x01, 0x00, 0x01 },
        &.{ 0x02, 0x0a, 0x00, 0x01, 0x00, 0x00 },
        &.{ 0x03, 0x0a, 0x00, 0x00, 0x00, 0x01 },
        &.{ 0x06, 0x00 },
        &.{ 0x06, 0x00, 0x05, 0x01, 0x02 },
        &.{ 0x07, 0x03, 0x01, 0x02 },
        &.{ 0x0a, 0x04, 0x05, 0x01, 0x02 },
        &.{ 0x0e, 0x04, 0x05, 0x05, 0x01, 0x02 },
        &.{ 0x18, 0x00, 0x00 },
        &.{ 0x18, 0x00, 0x00, 0x04, 1, 2, 3, 4 },
        &.{ 0x1a, 1, 2, 3 },
        &.{ 0x1b, 1, 2, 3, 4, 5, 6, 7 },
        &.{ 0x1c, 0x00 },
        &.{ 0x1d, 0x00, 0x05, 1, 2 },
    };
    for (cases) |bytes| {
        var pos: usize = 0;
        try std.testing.expectError(error.Truncated, decode(bytes, &pos));
        try std.testing.expectEqual(@as(usize, 0), pos);
    }
}

test "new connection id length rejection" {
    var out: [64]u8 = undefined;
    const zero = Frame{ .new_connection_id = .{ .sequence = 1, .retire_prior_to = 0, .cid = ConnectionId{}, .reset_token = @as(StatelessResetToken, @splat(0)) } };
    try std.testing.expectError(error.InvalidFrame, encodedLen(zero));
    try std.testing.expectError(error.InvalidFrame, encode(&out, zero));
    const too_long = Frame{ .new_connection_id = .{ .sequence = 1, .retire_prior_to = 0, .cid = ConnectionId{ .len = 21 }, .reset_token = @as(StatelessResetToken, @splat(0)) } };
    try std.testing.expectError(error.InvalidFrame, encodedLen(too_long));
    try std.testing.expectError(error.InvalidFrame, encode(&out, too_long));

    var bytes: [64]u8 = undefined;
    bytes[0] = 0x18;
    bytes[1] = 0x01;
    bytes[2] = 0x00;
    bytes[3] = 0x00;
    @memset(bytes[4..20], 0xaa);
    var pos: usize = 0;
    try std.testing.expectError(error.InvalidFrame, decode(bytes[0..20], &pos));
    try std.testing.expectEqual(@as(usize, 0), pos);
    bytes[3] = 21;
    try std.testing.expectError(error.InvalidFrame, decode(bytes[0..40], &pos));
    try std.testing.expectEqual(@as(usize, 0), pos);
}

test "frame encoding validation" {
    var out: [64]u8 = undefined;
    try std.testing.expectError(error.FrameEncodingError, encodedLen(.{ .padding = 0 }));
    try std.testing.expectError(error.FrameEncodingError, encode(&out, .{ .padding = 0 }));
    try std.testing.expectError(error.InvalidVarint, encodedLen(.{ .max_data = types.max_varint + 1 }));
    try std.testing.expectError(error.InvalidVarint, encode(&out, .{ .max_data = types.max_varint + 1 }));
    const bad_stream = Frame{ .stream = .{ .stream_id = types.max_varint + 1, .offset = 0, .data = "", .fin = false } };
    try std.testing.expectError(error.StreamIdError, encodedLen(bad_stream));
    try std.testing.expectError(error.StreamIdError, encode(&out, bad_stream));
    const bad_close = Frame{ .connection_close = .{ .error_code = 0, .frame_type = null, .reason = "", .is_application = false } };
    try std.testing.expectError(error.FrameEncodingError, encodedLen(bad_close));
    try std.testing.expectError(error.FrameEncodingError, encode(&out, bad_close));
    const bad_ack = Frame{ .ack = .{ .largest_ack = 1, .ack_delay = 0, .first_ack_range = 2, .range_count = 0, .remaining = &.{} } };
    try std.testing.expectError(error.InvalidFrame, encodedLen(bad_ack));
    try std.testing.expectError(error.Truncated, encode(out[0..0], .ping));
    try std.testing.expectError(error.Truncated, encode(out[0..4], .{ .padding = 5 }));
    const stream_frame = Frame{ .stream = .{ .stream_id = 4, .offset = 1000, .data = "abcdef", .fin = true } };
    const need = try encodedLen(stream_frame);
    try std.testing.expectError(error.Truncated, encode(out[0 .. need - 1], stream_frame));
    try std.testing.expectEqual(need, try encode(out[0..need], stream_frame));
}

test "malformed input never panics" {
    var prng = std.Random.DefaultPrng.init(0x5eed_1234);
    const random = prng.random();
    var input: [96]u8 = undefined;
    var iteration: usize = 0;
    while (iteration < 2000) : (iteration += 1) {
        const len = random.uintLessThan(usize, input.len + 1);
        random.bytes(input[0..len]);
        const bytes = input[0..len];
        var pos: usize = random.uintLessThan(usize, len + 3);
        const start = pos;
        if (decode(bytes, &pos)) |frame| {
            try std.testing.expect(pos > start);
            try std.testing.expect(pos <= len);
            _ = encodedLen(frame) catch {};
            var out: [512]u8 = undefined;
            _ = encode(&out, frame) catch {};
        } else |_| {
            try std.testing.expectEqual(start, pos);
        }
    }
}
