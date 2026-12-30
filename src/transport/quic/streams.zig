const std = @import("std");
const types = @import("types.zig");

pub const Error = error{
    InvalidStreamId,
    StreamLimitError,
    StreamStateError,
    FlowControlError,
    FinalSizeError,
    WouldBlock,
    WriteMore,
    OutOfMemory,
};

pub fn isClientInitiated(id: u64) bool {
    return (id & 1) == 0;
}

pub fn isServerInitiated(id: u64) bool {
    return (id & 1) == 1;
}

pub fn isUnidirectional(id: u64) bool {
    return (id & 2) != 0;
}

pub fn isBidirectional(id: u64) bool {
    return (id & 2) == 0;
}

pub fn streamIndex(id: u64) u64 {
    return id >> 2;
}

pub fn makeId(index: u64, server: bool, uni: bool) Error!u64 {
    if (index > ((types.max_varint - 3) >> 2)) return error.InvalidStreamId;
    return (index << 2) | @as(u64, if (server) 1 else 0) | @as(u64, if (uni) 2 else 0);
}

pub const Range = struct {
    start: u64,
    end: u64,
};

pub const default_max_reassembler_size: usize = 1024 * 1024;

pub const InsertResult = struct {
    data: []const u8,
    fin: bool,
};

pub const Reassembler = struct {
    allocator: std.mem.Allocator,
    max_size: usize = default_max_reassembler_size,
    data: std.ArrayList(u8) = .empty,
    ranges: std.ArrayList(Range) = .empty,
    contiguous: u64 = 0,
    highest: u64 = 0,
    final_size: ?u64 = null,
    delivered: u64 = 0,
    fin_delivered: bool = false,

    pub fn init(allocator: std.mem.Allocator) Reassembler {
        return .{ .allocator = allocator };
    }

    pub fn initWithLimit(allocator: std.mem.Allocator, max_size: usize) Reassembler {
        return .{ .allocator = allocator, .max_size = max_size };
    }

    pub fn deinit(self: *Reassembler) void {
        self.data.deinit(self.allocator);
        self.ranges.deinit(self.allocator);
    }

    pub fn insert(self: *Reassembler, offset: u64, bytes: []const u8, fin: bool) Error!InsertResult {
        const len_u64: u64 = @intCast(bytes.len);
        const end = std.math.add(u64, offset, len_u64) catch return error.FlowControlError;
        if (end > types.max_varint) return error.FlowControlError;
        if (end > @as(u64, self.max_size)) return error.FlowControlError;
        if (self.final_size) |fs| {
            if (end > fs) return error.FinalSizeError;
            if (fin and end != fs) return error.FinalSizeError;
        }
        if (fin) {
            if (self.final_size) |fs| {
                if (fs != end) return error.FinalSizeError;
            } else {
                self.final_size = end;
            }
        }
        for (self.ranges.items) |range| {
            const ov_start = @max(range.start, offset);
            const ov_end = @min(range.end, end);
            if (ov_start < ov_end) {
                const new_start = std.math.cast(usize, ov_start - offset) orelse return error.FlowControlError;
                const new_end = std.math.cast(usize, ov_end - offset) orelse return error.FlowControlError;
                const old_start = std.math.cast(usize, ov_start) orelse return error.FlowControlError;
                const old_end = std.math.cast(usize, ov_end) orelse return error.FlowControlError;
                if (new_end > bytes.len or old_end > self.data.items.len) return error.StreamStateError;
                if (!std.mem.eql(u8, bytes[new_start..new_end], self.data.items[old_start..old_end])) {
                    return error.StreamStateError;
                }
            }
        }
        if (bytes.len > 0) {
            const end_usize = std.math.cast(usize, end) orelse return error.FlowControlError;
            if (end_usize > self.data.items.len) try self.data.resize(self.allocator, end_usize);
            const start_usize = std.math.cast(usize, offset) orelse return error.FlowControlError;
            @memcpy(self.data.items[start_usize..end_usize], bytes);
            try mergeRange(self.allocator, &self.ranges, offset, end);
        }
        if (end > self.highest) self.highest = end;
        if (self.ranges.items.len > 0 and self.ranges.items[0].start == 0) {
            self.contiguous = self.ranges.items[0].end;
        }
        const complete = if (self.final_size) |fs| self.contiguous >= fs else false;
        var out: InsertResult = .{ .data = &.{}, .fin = false };
        if (self.contiguous > self.delivered) {
            const from = std.math.cast(usize, self.delivered) orelse return error.FlowControlError;
            const to = std.math.cast(usize, self.contiguous) orelse return error.FlowControlError;
            if (to > self.data.items.len) return error.FlowControlError;
            out.data = self.data.items[from..to];
            self.delivered = self.contiguous;
        }
        if (complete and !self.fin_delivered) {
            self.fin_delivered = true;
            out.fin = true;
        }
        return out;
    }

    pub fn clear(self: *Reassembler) void {
        self.data.clearRetainingCapacity();
        self.ranges.clearRetainingCapacity();
        self.contiguous = 0;
        self.highest = 0;
        self.final_size = null;
        self.delivered = 0;
        self.fin_delivered = false;
    }
};

fn mergeRange(allocator: std.mem.Allocator, ranges: *std.ArrayList(Range), start: u64, end: u64) Error!void {
    var i: usize = 0;
    while (i < ranges.items.len and ranges.items[i].end < start) : (i += 1) {}
    var merged_start = start;
    var merged_end = end;
    var j = i;
    while (j < ranges.items.len and ranges.items[j].start <= merged_end) : (j += 1) {
        merged_start = @min(merged_start, ranges.items[j].start);
        merged_end = @max(merged_end, ranges.items[j].end);
    }
    if (j == i) {
        try ranges.insert(allocator, i, .{ .start = merged_start, .end = merged_end });
        return;
    }
    ranges.items[i] = .{ .start = merged_start, .end = merged_end };
    if (j > i + 1) {
        const remove = j - (i + 1);
        std.mem.copyForwards(Range, ranges.items[i + 1 ..], ranges.items[j..]);
        ranges.shrinkRetainingCapacity(ranges.items.len - remove);
    }
}

fn saturatingAdd(a: u64, b: u64) u64 {
    const sum = std.math.add(u64, a, b) catch return types.max_varint;
    return @min(sum, types.max_varint);
}

pub const SendState = enum { ready, send, data_sent, data_recvd, reset_sent, reset_recvd };
pub const RecvState = enum { recv, size_known, data_recvd, data_read, reset_recvd, reset_read };

pub const WriteStatus = enum { ok, would_block, write_more };

pub const WriteResult = struct {
    status: WriteStatus,
    written: usize,
};

pub const SendChunk = struct {
    offset: u64,
    data: []const u8,
    fin: bool,
};

pub const ReceiveOutcome = struct {
    data: []const u8,
    fin: bool,
};

pub const ResetOutcome = struct {
    credit: u64,
    first: bool,
    final_size: u64,
};

pub const StopOutcome = struct {
    credit: u64,
    first: bool,
    final_size: u64,
    error_code: u64,
    reset_queued: bool,
};

pub const AckOutcome = struct {
    closed: bool,
    fin_acked: bool,
    acked_new: u64,
};

pub const max_notify_chunk: usize = 64;

pub const OpenedStreams = struct {
    ids: [max_notify_chunk]u64 = undefined,
    len: usize = 0,
};

pub const StreamConfig = struct {
    is_server: bool = true,
    max_streams_bidi: u64 = 16,
    max_streams_uni: u64 = 16,
    peer_max_streams_bidi: u64 = 16,
    peer_max_streams_uni: u64 = 16,
    max_data: u64 = 1024 * 1024,
    peer_max_data: u64 = 1024 * 1024,
    max_stream_data_bidi_local: u64 = 128 * 1024,
    max_stream_data_bidi_remote: u64 = 128 * 1024,
    max_stream_data_uni: u64 = 16 * 1024,
    peer_max_stream_data_bidi_local: u64 = 128 * 1024,
    peer_max_stream_data_bidi_remote: u64 = 128 * 1024,
    peer_max_stream_data_uni: u64 = 16 * 1024,
    send_queue_limit: usize = 64 * 1024,
};

pub const Stream = struct {
    id: u64,
    bidi: bool,
    local_initiated: bool,
    recv: Reassembler,
    recv_state: RecvState = .recv,
    recv_final_size: ?u64 = null,
    recv_reset: bool = false,
    reset_error_code: u64 = 0,
    recv_credit_returned: bool = false,
    recv_local_limit: u64,
    send_window_limit: u64,
    send_buf: std.ArrayList(u8) = .empty,
    send_base: u64 = 0,
    send_offset: u64 = 0,
    send_sent: u64 = 0,
    send_acked: u64 = 0,
    send_acked_ranges: std.ArrayList(Range) = .empty,
    send_fin_queued: bool = false,
    send_fin_sent: bool = false,
    send_fin_acked: bool = false,
    send_reset_code: ?u64 = null,
    send_final_size: u64 = 0,
    reset_queued: bool = false,
    reset_sent: bool = false,
    reset_acked: bool = false,
    stop_sending_received: bool = false,
    stop_error_code: u64 = 0,
    send_credit_released: bool = false,
    send_state: SendState = .ready,
    closed: bool = false,
    stream_credit_returned: bool = false,
};

pub const StreamTable = struct {
    allocator: std.mem.Allocator,
    is_server: bool,
    streams: std.ArrayList(Stream) = .empty,
    peer_bidi_opened: u64 = 0,
    peer_uni_opened: u64 = 0,
    local_bidi_opened: u64 = 0,
    local_uni_opened: u64 = 0,
    max_streams_bidi: u64,
    max_streams_uni: u64,
    peer_max_streams_bidi: u64,
    peer_max_streams_uni: u64,
    max_data: u64,
    peer_max_data: u64,
    max_stream_data_bidi_local: u64,
    max_stream_data_bidi_remote: u64,
    max_stream_data_uni: u64,
    peer_max_stream_data_bidi_local: u64,
    peer_max_stream_data_bidi_remote: u64,
    peer_max_stream_data_uni: u64,
    send_queue_limit: usize,
    recv_used: u64 = 0,
    send_used: u64 = 0,

    pub fn init(allocator: std.mem.Allocator, config: StreamConfig) StreamTable {
        return .{
            .allocator = allocator,
            .is_server = config.is_server,
            .max_streams_bidi = config.max_streams_bidi,
            .max_streams_uni = config.max_streams_uni,
            .peer_max_streams_bidi = config.peer_max_streams_bidi,
            .peer_max_streams_uni = config.peer_max_streams_uni,
            .max_data = config.max_data,
            .peer_max_data = config.peer_max_data,
            .max_stream_data_bidi_local = config.max_stream_data_bidi_local,
            .max_stream_data_bidi_remote = config.max_stream_data_bidi_remote,
            .max_stream_data_uni = config.max_stream_data_uni,
            .peer_max_stream_data_bidi_local = config.peer_max_stream_data_bidi_local,
            .peer_max_stream_data_bidi_remote = config.peer_max_stream_data_bidi_remote,
            .peer_max_stream_data_uni = config.peer_max_stream_data_uni,
            .send_queue_limit = config.send_queue_limit,
        };
    }

    pub fn deinit(self: *StreamTable) void {
        for (self.streams.items) |*stream| {
            stream.recv.deinit();
            stream.send_buf.deinit(self.allocator);
            stream.send_acked_ranges.deinit(self.allocator);
        }
        self.streams.deinit(self.allocator);
    }

    pub fn streamCount(self: *const StreamTable) usize {
        return self.streams.items.len;
    }

    fn findIndex(self: *StreamTable, id: u64) ?usize {
        for (self.streams.items, 0..) |stream, i| {
            if (stream.id == id) return i;
        }
        return null;
    }

    pub fn get(self: *StreamTable, id: u64) ?*Stream {
        const index = self.findIndex(id) orelse return null;
        return &self.streams.items[index];
    }

    fn createStream(self: *StreamTable, id: u64, bidi: bool, local: bool) Error!*Stream {
        var recv_limit: u64 = 0;
        var send_limit: u64 = 0;
        if (local) {
            if (bidi) {
                recv_limit = self.max_stream_data_bidi_local;
                send_limit = self.peer_max_stream_data_bidi_remote;
            } else {
                send_limit = self.peer_max_stream_data_uni;
            }
        } else {
            if (bidi) {
                recv_limit = self.max_stream_data_bidi_remote;
                send_limit = self.peer_max_stream_data_bidi_local;
            } else {
                recv_limit = self.max_stream_data_uni;
            }
        }
        const recv_limit_usize = std.math.cast(usize, recv_limit) orelse std.math.maxInt(usize);
        try self.streams.append(self.allocator, .{
            .id = id,
            .bidi = bidi,
            .local_initiated = local,
            .recv = Reassembler.initWithLimit(self.allocator, recv_limit_usize),
            .recv_local_limit = recv_limit,
            .send_window_limit = send_limit,
        });
        return &self.streams.items[self.streams.items.len - 1];
    }

    pub fn openPeerUpTo(self: *StreamTable, id: u64) Error!OpenedStreams {
        if (id > types.max_varint) return error.InvalidStreamId;
        const peer_is_client = self.is_server;
        if (isClientInitiated(id) != peer_is_client) return error.StreamStateError;
        const uni = isUnidirectional(id);
        const idx = streamIndex(id);
        const already = if (uni) self.peer_uni_opened else self.peer_bidi_opened;
        if (idx < already) return OpenedStreams{};
        if (uni) {
            if (idx >= self.max_streams_uni) return error.StreamLimitError;
        } else {
            if (idx >= self.max_streams_bidi) return error.StreamLimitError;
        }
        const target = idx + 1;
        const count = @min(target - already, max_notify_chunk);
        const start_len = self.streams.items.len;
        const old_opened = already;
        errdefer {
            while (self.streams.items.len > start_len) {
                var removed = self.streams.pop().?;
                removed.recv.deinit();
                removed.send_buf.deinit(self.allocator);
                removed.send_acked_ranges.deinit(self.allocator);
            }
            if (uni) {
                self.peer_uni_opened = old_opened;
            } else {
                self.peer_bidi_opened = old_opened;
            }
        }
        var result = OpenedStreams{};
        var i = already;
        const last = already + count;
        while (i < last) : (i += 1) {
            const new_id = try makeId(i, !self.is_server, uni);
            _ = try self.createStream(new_id, !uni, false);
            result.ids[result.len] = new_id;
            result.len += 1;
            if (uni) {
                self.peer_uni_opened = i + 1;
            } else {
                self.peer_bidi_opened = i + 1;
            }
        }
        return result;
    }

    pub fn openLocalUni(self: *StreamTable) Error!u64 {
        const idx = self.local_uni_opened;
        if (idx >= self.peer_max_streams_uni) return error.StreamLimitError;
        const id = try makeId(idx, self.is_server, true);
        _ = try self.createStream(id, false, true);
        self.local_uni_opened += 1;
        return id;
    }

    pub fn writeStream(self: *StreamTable, id: u64, chunks: []const []const u8, fin: bool) Error!WriteResult {
        const stream = self.get(id) orelse return error.StreamStateError;
        if (!self.canSend(stream)) return error.StreamStateError;
        if (stream.send_reset_code != null or stream.send_fin_queued or stream.closed) return error.StreamStateError;
        var total: u64 = 0;
        for (chunks) |chunk| {
            if (chunk.len > types.max_varint) return error.FlowControlError;
            total = std.math.add(u64, total, @as(u64, @intCast(chunk.len))) catch return error.FlowControlError;
        }
        if (total == 0) {
            if (fin) stream.send_fin_queued = true;
            return .{ .status = .ok, .written = 0 };
        }
        if (total > types.max_varint) return error.FlowControlError;
        const stream_avail = if (stream.send_window_limit > stream.send_offset) stream.send_window_limit - stream.send_offset else 0;
        const conn_avail = if (self.peer_max_data > self.send_used) self.peer_max_data - self.send_used else 0;
        const flow_avail_u64 = @min(stream_avail, conn_avail);
        const flow_avail: usize = @intCast(@min(flow_avail_u64, @as(u64, std.math.maxInt(usize))));
        const buffered = stream.send_offset - stream.send_acked;
        const queue_avail: usize = if (buffered < self.send_queue_limit) self.send_queue_limit - @as(usize, @intCast(buffered)) else 0;
        const total_usize: usize = @intCast(total);
        const accepted = @min(total_usize, @min(flow_avail, queue_avail));
        if (accepted > 0) {
            stream.send_buf.ensureUnusedCapacity(self.allocator, accepted) catch return error.OutOfMemory;
            var remaining = accepted;
            for (chunks) |chunk| {
                if (remaining == 0) break;
                const take = @min(remaining, chunk.len);
                stream.send_buf.appendSliceAssumeCapacity(chunk[0..take]);
                remaining -= take;
            }
            stream.send_offset += @intCast(accepted);
            self.send_used += @intCast(accepted);
            if (stream.send_state == .ready) stream.send_state = .send;
        }
        if (accepted == total_usize and fin) stream.send_fin_queued = true;
        const status: WriteStatus = if (accepted == total_usize) .ok else if (flow_avail <= queue_avail) .would_block else .write_more;
        return .{ .status = status, .written = accepted };
    }

    pub fn takeSendChunk(self: *StreamTable, id: u64, max_len: usize) ?SendChunk {
        const stream = self.get(id) orelse return null;
        if (stream.send_reset_code != null or stream.closed) return null;
        const avail = if (stream.send_offset > stream.send_sent) stream.send_offset - stream.send_sent else 0;
        const take: usize = @intCast(@min(avail, @as(u64, max_len)));
        const fin = stream.send_fin_queued and !stream.send_fin_sent and stream.send_sent + @as(u64, @intCast(take)) == stream.send_offset;
        if (take == 0 and !fin) return null;
        const data = self.resolveSendSlice(id, stream.send_sent, take) catch return null;
        return .{ .offset = stream.send_sent, .data = data, .fin = fin };
    }

    pub fn markSendChunk(self: *StreamTable, id: u64, len: usize, fin: bool) Error!void {
        const stream = self.get(id) orelse return error.StreamStateError;
        const len_u64 = std.math.cast(u64, len) orelse return error.StreamStateError;
        const next_sent = std.math.add(u64, stream.send_sent, len_u64) catch return error.StreamStateError;
        if (next_sent > stream.send_offset) return error.StreamStateError;
        if (fin and (!stream.send_fin_queued or stream.send_fin_sent or next_sent != stream.send_offset)) {
            return error.StreamStateError;
        }
        stream.send_sent = next_sent;
        if (len > 0 and stream.send_state == .ready) stream.send_state = .send;
        if (fin) {
            stream.send_fin_sent = true;
            stream.send_state = .data_sent;
        } else if (stream.send_sent == stream.send_offset and stream.send_fin_queued) {
            stream.send_state = .data_sent;
        }
    }

    pub fn resolveSendSlice(self: *StreamTable, id: u64, offset: u64, len: usize) Error![]const u8 {
        const stream = self.get(id) orelse return error.StreamStateError;
        if (len == 0) return &.{};
        if (offset < stream.send_base) return error.StreamStateError;
        const rel_u64 = offset - stream.send_base;
        const rel = std.math.cast(usize, rel_u64) orelse return error.StreamStateError;
        if (rel > stream.send_buf.items.len or len > stream.send_buf.items.len - rel) return error.StreamStateError;
        return stream.send_buf.items[rel .. rel + len];
    }

    pub fn ackStream(self: *StreamTable, id: u64, offset: u64, len: usize, fin: bool) Error!AckOutcome {
        const stream = self.get(id) orelse return error.StreamStateError;
        const old_acked = stream.send_acked;
        if (len > 0) {
            const end = std.math.add(u64, offset, @as(u64, @intCast(len))) catch return error.StreamStateError;
            try mergeRange(self.allocator, &stream.send_acked_ranges, offset, end);
        }
        var new_acked = old_acked;
        if (stream.send_acked_ranges.items.len > 0 and stream.send_acked_ranges.items[0].start == 0) {
            new_acked = stream.send_acked_ranges.items[0].end;
        }
        if (new_acked > stream.send_offset) new_acked = stream.send_offset;
        const acked_new = if (new_acked > old_acked) new_acked - old_acked else 0;
        if (new_acked > old_acked) {
            stream.send_acked = new_acked;
            if (new_acked > stream.send_base) {
                const drop_u64 = new_acked - stream.send_base;
                const drop = std.math.cast(usize, drop_u64) orelse stream.send_buf.items.len;
                if (drop >= stream.send_buf.items.len) {
                    stream.send_buf.clearRetainingCapacity();
                    stream.send_base = new_acked;
                } else {
                    const keep = stream.send_buf.items.len - drop;
                    std.mem.copyForwards(u8, stream.send_buf.items[0..keep], stream.send_buf.items[drop..]);
                    stream.send_buf.shrinkRetainingCapacity(keep);
                    stream.send_base = new_acked;
                }
            }
        }
        if (fin and stream.send_fin_sent and offset + @as(u64, @intCast(len)) == stream.send_offset and stream.send_acked >= stream.send_offset) {
            stream.send_fin_acked = true;
            stream.send_state = .data_recvd;
        }
        const fin_acked = stream.send_fin_acked;
        const closed = self.retireIfClosed(id);
        return .{ .closed = closed, .fin_acked = fin_acked, .acked_new = acked_new };
    }

    pub fn receiveStream(self: *StreamTable, id: u64, offset: u64, data: []const u8, fin: bool) Error!ReceiveOutcome {
        const stream = self.get(id) orelse return error.StreamStateError;
        if (!self.canReceive(stream)) return error.StreamStateError;
        const end = std.math.add(u64, offset, @as(u64, @intCast(data.len))) catch return error.FlowControlError;
        if (end > types.max_varint) return error.FlowControlError;
        if (end > stream.recv_local_limit) return error.FlowControlError;
        if (stream.recv_reset) {
            if (stream.recv_final_size) |fs| {
                if (end > fs) return error.FinalSizeError;
            }
            return .{ .data = &.{}, .fin = false };
        }
        const old_high = stream.recv.highest;
        const new_high = @max(old_high, end);
        const delta = new_high - old_high;
        if (self.recv_used > self.max_data or delta > self.max_data - self.recv_used) return error.FlowControlError;
        const inserted = try stream.recv.insert(offset, data, fin);
        self.recv_used += delta;
        if (stream.recv.final_size) |fs| {
            if (stream.recv.contiguous >= fs) {
                stream.recv_state = .data_read;
            } else {
                stream.recv_state = .size_known;
            }
        } else {
            stream.recv_state = .recv;
        }
        return .{ .data = inserted.data, .fin = inserted.fin };
    }

    pub fn receiveReset(self: *StreamTable, id: u64, error_code: u64, final_size: u64) Error!ResetOutcome {
        const stream = self.get(id) orelse return error.StreamStateError;
        if (!self.canReceive(stream)) return error.StreamStateError;
        if (final_size > types.max_varint) return error.FinalSizeError;
        if (final_size < stream.recv.highest) return error.FinalSizeError;
        if (stream.recv_final_size) |fs| {
            if (fs != final_size) return error.FinalSizeError;
        }
        if (stream.recv_reset) {
            return .{ .credit = 0, .first = false, .final_size = stream.recv_final_size orelse final_size };
        }
        var credit: u64 = 0;
        if (!stream.recv_credit_returned) {
            credit = stream.recv.highest - stream.recv.delivered;
            stream.recv_credit_returned = true;
            if (credit > 0) self.extendMaxData(credit);
        }
        stream.recv_final_size = final_size;
        stream.recv_reset = true;
        stream.reset_error_code = error_code;
        stream.recv_state = .reset_read;
        stream.recv.clear();
        return .{ .credit = credit, .first = true, .final_size = final_size };
    }

    fn resetSendInternal(self: *StreamTable, stream: *Stream, error_code: u64) ResetOutcome {
        if (stream.send_reset_code != null) {
            return .{ .credit = 0, .first = false, .final_size = stream.send_final_size };
        }
        var credit: u64 = 0;
        if (!stream.send_credit_released) {
            credit = stream.send_offset - stream.send_sent;
            if (credit > self.send_used) credit = self.send_used;
            self.send_used -= credit;
            stream.send_credit_released = true;
        }
        stream.send_reset_code = error_code;
        stream.send_final_size = stream.send_sent;
        stream.send_offset = stream.send_sent;
        stream.send_buf.clearRetainingCapacity();
        stream.send_base = stream.send_sent;
        stream.send_fin_queued = false;
        stream.send_fin_sent = false;
        stream.reset_queued = true;
        stream.reset_sent = false;
        stream.reset_acked = false;
        stream.send_state = .reset_sent;
        return .{ .credit = credit, .first = true, .final_size = stream.send_final_size };
    }

    pub fn receiveStopSending(self: *StreamTable, id: u64, error_code: u64) Error!StopOutcome {
        const stream = self.get(id) orelse return error.StreamStateError;
        if (!self.canSend(stream)) return error.StreamStateError;
        if (stream.stop_sending_received or stream.send_reset_code != null) {
            return .{
                .credit = 0,
                .first = false,
                .final_size = stream.send_final_size,
                .error_code = stream.stop_error_code,
                .reset_queued = stream.reset_queued,
            };
        }
        stream.stop_sending_received = true;
        stream.stop_error_code = error_code;
        const res = self.resetSendInternal(stream, error_code);
        return .{
            .credit = res.credit,
            .first = true,
            .final_size = res.final_size,
            .error_code = error_code,
            .reset_queued = true,
        };
    }

    pub fn resetLocalStream(self: *StreamTable, id: u64, error_code: u64) Error!ResetOutcome {
        const stream = self.get(id) orelse return error.StreamStateError;
        if (!self.canSend(stream)) return error.StreamStateError;
        return self.resetSendInternal(stream, error_code);
    }

    pub fn applyMaxData(self: *StreamTable, value: u64) Error!void {
        if (value < self.peer_max_data) return error.FlowControlError;
        self.peer_max_data = value;
    }

    pub fn applyMaxStreamData(self: *StreamTable, id: u64, value: u64) Error!void {
        const stream = self.get(id) orelse return error.StreamStateError;
        if (!self.canSend(stream)) return error.StreamStateError;
        if (value < stream.send_window_limit) return error.FlowControlError;
        stream.send_window_limit = value;
    }

    pub fn applyMaxStreams(self: *StreamTable, bidi: bool, value: u64) Error!void {
        if (bidi) {
            if (value < self.peer_max_streams_bidi) return error.FlowControlError;
            self.peer_max_streams_bidi = value;
        } else {
            if (value < self.peer_max_streams_uni) return error.FlowControlError;
            self.peer_max_streams_uni = value;
        }
    }

    pub fn extendMaxData(self: *StreamTable, amount: u64) void {
        self.max_data = saturatingAdd(self.max_data, amount);
    }

    pub fn extendMaxStreamData(self: *StreamTable, id: u64, amount: u64) void {
        const stream = self.get(id) orelse return;
        if (!self.canReceive(stream)) return;
        stream.recv_local_limit = saturatingAdd(stream.recv_local_limit, amount);
        stream.recv.max_size = std.math.cast(usize, stream.recv_local_limit) orelse std.math.maxInt(usize);
    }

    pub fn extendMaxStreamsBidi(self: *StreamTable, amount: u64) void {
        self.max_streams_bidi = saturatingAdd(self.max_streams_bidi, amount);
    }

    pub fn extendMaxStreamsUni(self: *StreamTable, amount: u64) void {
        self.max_streams_uni = saturatingAdd(self.max_streams_uni, amount);
    }

    pub fn applyRemoteTransport(self: *StreamTable, peer_max_data: u64, peer_max_streams_bidi: u64, peer_max_streams_uni: u64, bidi_local: u64, bidi_remote: u64, uni: u64) void {
        self.peer_max_data = peer_max_data;
        self.peer_max_streams_bidi = peer_max_streams_bidi;
        self.peer_max_streams_uni = peer_max_streams_uni;
        self.peer_max_stream_data_bidi_local = bidi_local;
        self.peer_max_stream_data_bidi_remote = bidi_remote;
        self.peer_max_stream_data_uni = uni;
        for (self.streams.items) |*stream| {
            if (!self.canSend(stream)) continue;
            if (stream.bidi) {
                stream.send_window_limit = if (stream.local_initiated) bidi_remote else bidi_local;
            } else {
                stream.send_window_limit = uni;
            }
        }
    }

    pub fn retireIfClosed(self: *StreamTable, id: u64) bool {
        const index = self.findIndex(id) orelse return false;
        const stream = &self.streams.items[index];
        const recv_done = !self.canReceive(stream) or stream.recv_reset or stream.recv_state == .data_read or (stream.recv.final_size != null and stream.recv.fin_delivered);
        const send_done = !self.canSend(stream) or stream.send_fin_acked or stream.reset_acked;
        if (!recv_done or !send_done) return false;
        stream.recv.deinit();
        stream.send_buf.deinit(self.allocator);
        stream.send_acked_ranges.deinit(self.allocator);
        stream.closed = true;
        stream.stream_credit_returned = true;
        _ = self.streams.orderedRemove(index);
        return true;
    }

    pub fn canSend(self: *const StreamTable, stream: *const Stream) bool {
        _ = self;
        return stream.bidi or stream.local_initiated;
    }

    pub fn canReceive(self: *const StreamTable, stream: *const Stream) bool {
        _ = self;
        return stream.bidi or !stream.local_initiated;
    }
};

test "stream id parity and construction" {
    try std.testing.expect(isClientInitiated(0));
    try std.testing.expect(isClientInitiated(2));
    try std.testing.expect(!isClientInitiated(1));
    try std.testing.expect(isServerInitiated(3));
    try std.testing.expect(isBidirectional(0));
    try std.testing.expect(isUnidirectional(2));
    try std.testing.expect(isBidirectional(1));
    try std.testing.expect(isUnidirectional(3));
    try std.testing.expectEqual(@as(u64, 2), streamIndex(8));
    try std.testing.expectEqual(@as(u64, 0), try makeId(0, false, false));
    try std.testing.expectEqual(@as(u64, 2), try makeId(0, false, true));
    try std.testing.expectEqual(@as(u64, 1), try makeId(0, true, false));
    try std.testing.expectEqual(@as(u64, 3), try makeId(0, true, true));
    try std.testing.expectEqual(@as(u64, 23), try makeId(5, true, true));
    try std.testing.expectError(error.InvalidStreamId, makeId((types.max_varint >> 2) + 1, true, true));
}

test "reassembler delivers out of order contiguous data and fin once" {
    const allocator = std.testing.allocator;
    var r = Reassembler.init(allocator);
    defer r.deinit();
    var res = try r.insert(5, "fghij", false);
    try std.testing.expectEqual(@as(usize, 0), res.data.len);
    try std.testing.expect(!res.fin);
    try std.testing.expectEqual(@as(u64, 10), r.highest);
    try std.testing.expectEqual(@as(u64, 0), r.contiguous);
    res = try r.insert(0, "abc", false);
    try std.testing.expectEqualStrings("abc", res.data);
    try std.testing.expectEqual(@as(u64, 3), r.contiguous);
    res = try r.insert(3, "de", false);
    try std.testing.expectEqualStrings("defghij", res.data);
    try std.testing.expectEqual(@as(u64, 10), r.contiguous);
    res = try r.insert(10, "", true);
    try std.testing.expectEqual(@as(usize, 0), res.data.len);
    try std.testing.expect(res.fin);
    try std.testing.expectEqual(@as(?u64, 10), r.final_size);
    res = try r.insert(0, "abc", false);
    try std.testing.expectEqual(@as(usize, 0), res.data.len);
    try std.testing.expect(!res.fin);
    try std.testing.expectError(error.FinalSizeError, r.insert(10, "x", false));
    try std.testing.expectError(error.FinalSizeError, r.insert(9, "", true));
}

test "reassembler zero length fin overlap mismatch and reset clear" {
    const allocator = std.testing.allocator;
    var r = Reassembler.init(allocator);
    defer r.deinit();
    var res = try r.insert(0, "", true);
    try std.testing.expect(res.fin);
    try std.testing.expectEqual(@as(usize, 0), res.data.len);
    r.clear();
    try std.testing.expectEqual(@as(?u64, null), r.final_size);
    res = try r.insert(2, "cd", false);
    try std.testing.expectEqual(@as(usize, 0), res.data.len);
    res = try r.insert(0, "ab", false);
    try std.testing.expectEqualStrings("abcd", res.data);
    try std.testing.expectError(error.StreamStateError, r.insert(1, "XX", false));
    res = try r.insert(1, "bc", false);
    try std.testing.expectEqual(@as(usize, 0), res.data.len);
}

test "stream table opens peer streams implicitly and enforces limits" {
    const allocator = std.testing.allocator;
    var t = StreamTable.init(allocator, .{ .is_server = true, .max_streams_bidi = 2, .max_streams_uni = 1 });
    defer t.deinit();
    var opened = try t.openPeerUpTo(4);
    try std.testing.expectEqual(@as(usize, 2), opened.len);
    try std.testing.expectEqual(@as(u64, 0), opened.ids[0]);
    try std.testing.expectEqual(@as(u64, 4), opened.ids[1]);
    try std.testing.expect(t.get(0) != null);
    try std.testing.expect(t.get(4) != null);
    try std.testing.expectError(error.StreamLimitError, t.openPeerUpTo(8));
    try std.testing.expectError(error.StreamStateError, t.openPeerUpTo(1));
    opened = try t.openPeerUpTo(2);
    try std.testing.expectEqual(@as(usize, 1), opened.len);
    try std.testing.expectEqual(@as(u64, 2), opened.ids[0]);
    try std.testing.expect(!t.canSend(t.get(2).?));
    try std.testing.expect(t.canReceive(t.get(2).?));
    try std.testing.expectError(error.StreamLimitError, t.openPeerUpTo(6));
    try std.testing.expectEqual(@as(usize, 3), t.streamCount());
}

test "stream table local uni ids and peer limits" {
    const allocator = std.testing.allocator;
    var t = StreamTable.init(allocator, .{ .is_server = true, .peer_max_streams_uni = 2 });
    defer t.deinit();
    const first = try t.openLocalUni();
    const second = try t.openLocalUni();
    try std.testing.expectEqual(@as(u64, 3), first);
    try std.testing.expectEqual(@as(u64, 7), second);
    try std.testing.expectError(error.StreamLimitError, t.openLocalUni());
    try std.testing.expect(t.canSend(t.get(first).?));
    try std.testing.expect(!t.canReceive(t.get(first).?));
    try std.testing.expectError(error.StreamStateError, t.receiveStream(first, 0, "x", false));
}

test "stream receive flow control and window extension" {
    const allocator = std.testing.allocator;
    var t = StreamTable.init(allocator, .{ .is_server = true, .max_streams_bidi = 2, .max_data = 5, .max_stream_data_bidi_remote = 8 });
    defer t.deinit();
    _ = try t.openPeerUpTo(0);
    var out = try t.receiveStream(0, 0, "abcd", false);
    try std.testing.expectEqualStrings("abcd", out.data);
    _ = try t.openPeerUpTo(4);
    try std.testing.expectError(error.FlowControlError, t.receiveStream(4, 0, "ef", false));
    t.extendMaxData(4);
    try std.testing.expectEqual(@as(u64, 9), t.max_data);
    out = try t.receiveStream(4, 0, "ef", false);
    try std.testing.expectEqualStrings("ef", out.data);
    try std.testing.expectError(error.FlowControlError, t.receiveStream(0, 7, "abcdef", false));
    t.extendMaxStreamData(0, 6);
    try std.testing.expectEqual(@as(u64, 14), t.get(0).?.recv_local_limit);
    try std.testing.expectEqual(@as(usize, 14), t.get(0).?.recv.max_size);
    out = try t.receiveStream(0, 4, "ef", false);
    try std.testing.expectEqualStrings("ef", out.data);
    t.extendMaxData(16);
    out = try t.receiveStream(0, 6, "ghijklmn", false);
    try std.testing.expectEqualStrings("ghijklmn", out.data);
    try std.testing.expectError(error.FlowControlError, t.receiveStream(0, 14, "x", false));
    t.extendMaxStreamData(0, types.max_varint);
    try std.testing.expectEqual(@as(u64, types.max_varint), t.get(0).?.recv_local_limit);
    try std.testing.expectEqual(@as(usize, types.max_varint), t.get(0).?.recv.max_size);
}

test "stream write flow control would block and write more" {
    const allocator = std.testing.allocator;
    var t = StreamTable.init(allocator, .{
        .is_server = true,
        .max_streams_bidi = 2,
        .peer_max_stream_data_bidi_local = 5,
        .peer_max_data = 7,
        .send_queue_limit = 64,
    });
    defer t.deinit();
    _ = try t.openPeerUpTo(0);
    var res = try t.writeStream(0, &.{"hello"}, true);
    try std.testing.expectEqual(WriteStatus.ok, res.status);
    try std.testing.expectEqual(@as(usize, 5), res.written);
    try std.testing.expect(t.get(0).?.send_fin_queued);
    try std.testing.expectError(error.StreamStateError, t.writeStream(0, &.{"x"}, false));
    _ = try t.openPeerUpTo(4);
    res = try t.writeStream(4, &.{"abcd"}, false);
    try std.testing.expectEqual(WriteStatus.would_block, res.status);
    try std.testing.expectEqual(@as(usize, 2), res.written);
    try t.applyMaxData(10);
    res = try t.writeStream(4, &.{"cdef"}, false);
    try std.testing.expectEqual(WriteStatus.would_block, res.status);
    try std.testing.expectEqual(@as(usize, 3), res.written);
}

test "stream send queue write more take ack and compact" {
    const allocator = std.testing.allocator;
    var t = StreamTable.init(allocator, .{
        .is_server = true,
        .max_streams_bidi = 1,
        .peer_max_stream_data_bidi_local = 100,
        .peer_max_data = 100,
        .send_queue_limit = 4,
    });
    defer t.deinit();
    _ = try t.openPeerUpTo(0);
    var res = try t.writeStream(0, &.{"abcdef"}, false);
    try std.testing.expectEqual(WriteStatus.write_more, res.status);
    try std.testing.expectEqual(@as(usize, 4), res.written);
    var chunk = t.takeSendChunk(0, 4).?;
    try std.testing.expectEqual(@as(u64, 0), chunk.offset);
    try std.testing.expectEqualStrings("abcd", chunk.data);
    try std.testing.expect(!chunk.fin);
    try t.markSendChunk(0, 4, false);
    var ack = try t.ackStream(0, 0, 4, false);
    try std.testing.expectEqual(@as(u64, 4), ack.acked_new);
    try std.testing.expect(!ack.closed);
    res = try t.writeStream(0, &.{"ef"}, true);
    try std.testing.expectEqual(WriteStatus.ok, res.status);
    try std.testing.expectEqual(@as(usize, 2), res.written);
    chunk = t.takeSendChunk(0, 100).?;
    try std.testing.expectEqual(@as(u64, 4), chunk.offset);
    try std.testing.expectEqualStrings("ef", chunk.data);
    try std.testing.expect(chunk.fin);
    try t.markSendChunk(0, 2, true);
    try std.testing.expect(t.takeSendChunk(0, 100) == null);
    ack = try t.ackStream(0, 4, 2, true);
    try std.testing.expect(ack.fin_acked);
    try std.testing.expect(!ack.closed);
    const out = try t.receiveStream(0, 0, "x", true);
    try std.testing.expect(out.fin);
    try std.testing.expect(t.retireIfClosed(0));
    try std.testing.expectEqual(@as(usize, 0), t.streamCount());
}

test "zero length fin send chunk" {
    const allocator = std.testing.allocator;
    var t = StreamTable.init(allocator, .{ .is_server = true, .max_streams_bidi = 1 });
    defer t.deinit();
    _ = try t.openPeerUpTo(0);
    const res = try t.writeStream(0, &.{}, true);
    try std.testing.expectEqual(WriteStatus.ok, res.status);
    try std.testing.expectEqual(@as(usize, 0), res.written);
    const chunk = t.takeSendChunk(0, 100).?;
    try std.testing.expectEqual(@as(usize, 0), chunk.data.len);
    try std.testing.expect(chunk.fin);
    try t.markSendChunk(0, 0, true);
    try std.testing.expect(t.takeSendChunk(0, 100) == null);
}

test "reset and stop sending return credit exactly once" {
    const allocator = std.testing.allocator;
    var t = StreamTable.init(allocator, .{
        .is_server = true,
        .max_streams_bidi = 3,
        .max_stream_data_bidi_remote = 16,
        .max_data = 20,
        .peer_max_data = 20,
        .peer_max_stream_data_bidi_local = 10,
    });
    defer t.deinit();
    _ = try t.openPeerUpTo(0);
    var out = try t.receiveStream(0, 0, "abcd", false);
    try std.testing.expectEqualStrings("abcd", out.data);
    out = try t.receiveStream(0, 6, "efgh", false);
    try std.testing.expectEqual(@as(usize, 0), out.data.len);
    const r1 = try t.receiveReset(0, 0x2, 10);
    try std.testing.expect(r1.first);
    try std.testing.expectEqual(@as(u64, 6), r1.credit);
    try std.testing.expectEqual(@as(u64, 26), t.max_data);
    try std.testing.expectError(error.FinalSizeError, t.receiveReset(0, 0x2, 9));
    const r2 = try t.receiveReset(0, 0x2, 10);
    try std.testing.expect(!r2.first);
    try std.testing.expectEqual(@as(u64, 0), r2.credit);
    try std.testing.expectEqual(@as(u64, 26), t.max_data);
    _ = try t.openPeerUpTo(4);
    const res = try t.writeStream(4, &.{"hello"}, true);
    try std.testing.expectEqual(@as(usize, 5), res.written);
    var chunk = t.takeSendChunk(4, 2).?;
    try std.testing.expectEqualStrings("he", chunk.data);
    try t.markSendChunk(4, 2, false);
    const s1 = try t.receiveStopSending(4, 0x3);
    try std.testing.expect(s1.first);
    try std.testing.expectEqual(@as(u64, 3), s1.credit);
    try std.testing.expectEqual(@as(u64, 2), t.send_used);
    try std.testing.expect(s1.reset_queued);
    const s2 = try t.receiveStopSending(4, 0x3);
    try std.testing.expect(!s2.first);
    try std.testing.expectEqual(@as(u64, 0), s2.credit);
    try std.testing.expectEqual(@as(u64, 2), t.send_used);
    const s3 = try t.resetLocalStream(4, 0x3);
    try std.testing.expect(!s3.first);
    try std.testing.expectEqual(@as(u64, 0), s3.credit);
    try std.testing.expectEqual(@as(u64, 2), t.send_used);
    _ = try t.openPeerUpTo(8);
    const res2 = try t.writeStream(8, &.{"abcdef"}, false);
    try std.testing.expectEqual(@as(usize, 6), res2.written);
    chunk = t.takeSendChunk(8, 1).?;
    try std.testing.expectEqualStrings("a", chunk.data);
    try t.markSendChunk(8, 1, false);
    const l1 = try t.resetLocalStream(8, 0x4);
    try std.testing.expect(l1.first);
    try std.testing.expectEqual(@as(u64, 5), l1.credit);
    try std.testing.expectEqual(@as(u64, 3), t.send_used);
    const l2 = try t.resetLocalStream(8, 0x4);
    try std.testing.expect(!l2.first);
    try std.testing.expectEqual(@as(u64, 0), l2.credit);
    try std.testing.expectEqual(@as(u64, 3), t.send_used);
}

test "reassembler enforces max size and checked offsets" {
    const allocator = std.testing.allocator;
    var r = Reassembler.initWithLimit(allocator, 16);
    defer r.deinit();
    var res = try r.insert(12, "abcd", false);
    try std.testing.expectEqualStrings("", res.data);
    try std.testing.expectError(error.FlowControlError, r.insert(16, "x", false));
    try std.testing.expectError(error.FlowControlError, r.insert(types.max_varint - 1, "x", false));
    try std.testing.expectError(error.FlowControlError, r.insert(0, "0123456789abcdefg", false));
    try std.testing.expectEqual(@as(u64, 0), r.contiguous);
    res = try r.insert(0, "0123456789ab", false);
    try std.testing.expectEqualStrings("0123456789ababcd", res.data);
    try std.testing.expectEqual(@as(u64, 16), r.contiguous);
}

test "stream open peer rollback on oom and chunked high limits" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 1, .resize_fail_index = 0 });
    var t = StreamTable.init(failing.allocator(), .{ .is_server = true, .max_streams_bidi = 10 });
    defer t.deinit();
    try std.testing.expectError(error.OutOfMemory, t.openPeerUpTo(36));
    try std.testing.expectEqual(@as(usize, 0), t.streamCount());
    try std.testing.expectEqual(@as(u64, 0), t.peer_bidi_opened);
    failing.fail_index = std.math.maxInt(usize);
    failing.resize_fail_index = std.math.maxInt(usize);
    const opened = try t.openPeerUpTo(36);
    try std.testing.expectEqual(@as(usize, 10), opened.len);
    try std.testing.expectEqual(@as(usize, 10), t.streamCount());
    for (opened.ids[0..opened.len], 0..) |id, i| {
        try std.testing.expectEqual(@as(u64, @intCast(i * 4)), id);
    }
    try std.testing.expectEqual(@as(u64, 10), t.peer_bidi_opened);
    try std.testing.expectError(error.StreamLimitError, t.openPeerUpTo(40));

    var high = StreamTable.init(std.testing.allocator, .{ .is_server = true, .max_streams_bidi = 100 });
    defer high.deinit();
    var total: usize = 0;
    var expected: u64 = 0;
    while (true) {
        const part = try high.openPeerUpTo(99 * 4);
        if (part.len == 0) break;
        for (part.ids[0..part.len]) |id| {
            try std.testing.expectEqual(expected, id);
            expected += 4;
        }
        total += part.len;
        if (part.len < max_notify_chunk) break;
    }
    try std.testing.expectEqual(@as(usize, 100), total);
    try std.testing.expectEqual(@as(usize, 100), high.streamCount());
    try std.testing.expectEqual(@as(u64, 100), high.peer_bidi_opened);
    try std.testing.expectError(error.StreamLimitError, high.openPeerUpTo(100 * 4));
}

test "stream write oom leaves send state untouched and retries cleanly" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var t = StreamTable.init(failing.allocator(), .{
        .is_server = true,
        .max_streams_bidi = 1,
        .peer_max_stream_data_bidi_local = 100,
        .peer_max_data = 100,
        .send_queue_limit = 100,
    });
    defer t.deinit();
    _ = try t.openPeerUpTo(0);
    failing.fail_index = failing.alloc_index;
    try std.testing.expectError(error.OutOfMemory, t.writeStream(0, &.{ "abc", "def" }, false));
    try std.testing.expectEqual(@as(u64, 0), t.get(0).?.send_offset);
    try std.testing.expectEqual(@as(usize, 0), t.get(0).?.send_buf.items.len);
    try std.testing.expectEqual(@as(u64, 0), t.send_used);
    try std.testing.expect(t.takeSendChunk(0, 10) == null);
    failing.fail_index = std.math.maxInt(usize);
    const res = try t.writeStream(0, &.{ "abc", "def" }, false);
    try std.testing.expectEqual(WriteStatus.ok, res.status);
    try std.testing.expectEqual(@as(usize, 6), res.written);
    try std.testing.expectEqualStrings("abcdef", t.get(0).?.send_buf.items);
    try std.testing.expectEqual(@as(u64, 6), t.get(0).?.send_offset);
    try std.testing.expectEqual(@as(u64, 6), t.send_used);
    const chunk = t.takeSendChunk(0, 6).?;
    try std.testing.expectEqualStrings("abcdef", chunk.data);
}

test "mark send chunk validates fin before assigning sent" {
    const allocator = std.testing.allocator;
    var t = StreamTable.init(allocator, .{ .is_server = true, .max_streams_bidi = 1 });
    defer t.deinit();
    _ = try t.openPeerUpTo(0);
    var res = try t.writeStream(0, &.{"abc"}, false);
    try std.testing.expectEqual(@as(usize, 3), res.written);
    try std.testing.expectError(error.StreamStateError, t.markSendChunk(0, 1, true));
    try std.testing.expectEqual(@as(u64, 0), t.get(0).?.send_sent);
    try std.testing.expect(!t.get(0).?.send_fin_sent);
    try t.markSendChunk(0, 2, false);
    try std.testing.expectEqual(@as(u64, 2), t.get(0).?.send_sent);
    res = try t.writeStream(0, &.{"d"}, true);
    try std.testing.expectEqual(@as(usize, 1), res.written);
    try std.testing.expectError(error.StreamStateError, t.markSendChunk(0, 1, true));
    try std.testing.expectEqual(@as(u64, 2), t.get(0).?.send_sent);
    try t.markSendChunk(0, 2, true);
    try std.testing.expectEqual(@as(u64, 4), t.get(0).?.send_sent);
    try std.testing.expect(t.get(0).?.send_fin_sent);
    try std.testing.expectError(error.StreamStateError, t.markSendChunk(0, 0, true));
}

test "local bidi reset send side discards buffer and credits once" {
    const allocator = std.testing.allocator;
    var t = StreamTable.init(allocator, .{
        .is_server = true,
        .max_streams_bidi = 2,
        .max_stream_data_bidi_local = 16,
        .peer_max_data = 50,
        .peer_max_stream_data_bidi_remote = 20,
    });
    defer t.deinit();
    _ = try t.createStream(1, true, true);
    const res = try t.writeStream(1, &.{"abcdef"}, false);
    try std.testing.expectEqual(@as(usize, 6), res.written);
    try t.markSendChunk(1, 2, false);
    const first = try t.resetLocalStream(1, 0x5);
    try std.testing.expect(first.first);
    try std.testing.expectEqual(@as(u64, 4), first.credit);
    try std.testing.expectEqual(@as(usize, 0), t.get(1).?.send_buf.items.len);
    try std.testing.expectEqual(@as(u64, 2), t.send_used);
    const second = try t.resetLocalStream(1, 0x5);
    try std.testing.expect(!second.first);
    try std.testing.expectEqual(@as(u64, 0), second.credit);
    try std.testing.expectEqual(@as(u64, 2), t.send_used);
    try std.testing.expect(t.takeSendChunk(1, 10) == null);
}
