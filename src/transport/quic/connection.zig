const std = @import("std");
const types = @import("types.zig");
const varint = @import("varint.zig");
const frame = @import("frame.zig");
const crypto = @import("crypto.zig");
const tls = @import("tls.zig");
const streams = @import("streams.zig");

pub const Error = error{
    OutOfMemory,
    InvalidPacket,
    DecryptionFailed,
    UnsupportedVersion,
    UnsupportedPacket,
    InvalidState,
    BufferTooSmall,
    ProtocolError,
    CryptoError,
    HandshakeFailed,
    NoKeys,
    TransportParameterError,
    StreamLimitError,
    StreamStateError,
    FlowControlError,
    FinalSizeError,
};

pub const State = enum { idle, initial, handshake, established, closing, draining };

pub const StreamEvent = union(enum) {
    data: struct {
        stream_id: u64,
        bytes: []const u8,
        fin: bool,
    },
    reset: struct {
        stream_id: u64,
        error_code: u64 = 0,
    },
};

pub const Handler = struct {
    ptr: *anyopaque,
    onStream: *const fn (*anyopaque, *Connection, StreamEvent) void,
    onHandshake: ?*const fn (*anyopaque, *Connection) void = null,
    onStreamOpen: ?*const fn (*anyopaque, *Connection, u64) void = null,
    onStreamClose: ?*const fn (*anyopaque, *Connection, u64) void = null,
    onStreamReset: ?*const fn (*anyopaque, *Connection, u64, u64) void = null,
    onAck: ?*const fn (*anyopaque, *Connection, u64, u64) void = null,
    onStopSending: ?*const fn (*anyopaque, *Connection, u64, u64) void = null,
    onClose: ?*const fn (*anyopaque, *Connection) void = null,
    flush: ?*const fn (*anyopaque, *Connection, u64) void = null,
};

pub const TransportParams = struct {
    original_dcid: ?types.ConnectionId = null,
    max_idle_timeout_ms: u64 = 0,
    max_udp_payload_size: u64 = 1200,
    initial_max_data: u64 = 0,
    initial_max_stream_data_bidi_local: u64 = 0,
    initial_max_stream_data_bidi_remote: u64 = 0,
    initial_max_stream_data_uni: u64 = 0,
    initial_max_streams_bidi: u64 = 0,
    initial_max_streams_uni: u64 = 0,
    ack_delay_exponent: u64 = 3,
    max_ack_delay_ms: u64 = 25,
    disable_active_migration: bool = false,
    active_connection_id_limit: u64 = 2,
    initial_scid: ?types.ConnectionId = null,
    retry_scid: ?types.ConnectionId = null,
    max_datagram_frame_size: u64 = 0,

    pub fn encode(self: TransportParams, out: []u8) Error!usize {
        var pos: usize = 0;
        if (self.max_udp_payload_size < 1200) return error.TransportParameterError;
        try appendParamCid(out, &pos, 0x00, self.original_dcid);
        if (self.max_idle_timeout_ms != 0) try appendParamVarint(out, &pos, 0x01, self.max_idle_timeout_ms);
        try appendParamVarint(out, &pos, 0x03, self.max_udp_payload_size);
        try appendParamVarint(out, &pos, 0x04, self.initial_max_data);
        try appendParamVarint(out, &pos, 0x05, self.initial_max_stream_data_bidi_local);
        try appendParamVarint(out, &pos, 0x06, self.initial_max_stream_data_bidi_remote);
        try appendParamVarint(out, &pos, 0x07, self.initial_max_stream_data_uni);
        try appendParamVarint(out, &pos, 0x08, self.initial_max_streams_bidi);
        try appendParamVarint(out, &pos, 0x09, self.initial_max_streams_uni);
        try appendParamVarint(out, &pos, 0x0a, self.ack_delay_exponent);
        try appendParamVarint(out, &pos, 0x0b, self.max_ack_delay_ms);
        if (self.disable_active_migration) try appendParamRaw(out, &pos, 0x0c, &.{});
        try appendParamVarint(out, &pos, 0x0e, self.active_connection_id_limit);
        try appendParamCid(out, &pos, 0x0f, self.initial_scid);
        try appendParamCid(out, &pos, 0x10, self.retry_scid);
        if (self.max_datagram_frame_size != 0) try appendParamVarint(out, &pos, 0x20, self.max_datagram_frame_size);
        return pos;
    }

    pub fn decode(bytes: []const u8) Error!TransportParams {
        var params = TransportParams{};
        var seen: u64 = 0;
        var pos: usize = 0;
        while (pos < bytes.len) {
            const id = varint.decodeAt(bytes, &pos) catch return error.InvalidPacket;
            const len = varint.decodeAt(bytes, &pos) catch return error.InvalidPacket;
            const len_usize = std.math.cast(usize, len) orelse return error.InvalidPacket;
            if (len_usize > bytes.len - pos) return error.InvalidPacket;
            const value = bytes[pos .. pos + len_usize];
            pos += len_usize;
            if (id < 64) {
                const shift: u6 = @intCast(id);
                const bit = @as(u64, 1) << shift;
                if ((seen & bit) != 0) return error.TransportParameterError;
                seen |= bit;
            }
            switch (id) {
                0x00 => params.original_dcid = try decodeParamCid(value),
                0x01 => params.max_idle_timeout_ms = try decodeParamVarint(value),
                0x03 => {
                    params.max_udp_payload_size = try decodeParamVarint(value);
                    if (params.max_udp_payload_size < 1200) return error.TransportParameterError;
                },
                0x04 => params.initial_max_data = try decodeParamVarint(value),
                0x05 => params.initial_max_stream_data_bidi_local = try decodeParamVarint(value),
                0x06 => params.initial_max_stream_data_bidi_remote = try decodeParamVarint(value),
                0x07 => params.initial_max_stream_data_uni = try decodeParamVarint(value),
                0x08 => {
                    params.initial_max_streams_bidi = try decodeParamVarint(value);
                    if (params.initial_max_streams_bidi > (1 << 60)) return error.TransportParameterError;
                },
                0x09 => {
                    params.initial_max_streams_uni = try decodeParamVarint(value);
                    if (params.initial_max_streams_uni > (1 << 60)) return error.TransportParameterError;
                },
                0x0a => {
                    params.ack_delay_exponent = try decodeParamVarint(value);
                    if (params.ack_delay_exponent > 20) return error.TransportParameterError;
                },
                0x0b => {
                    params.max_ack_delay_ms = try decodeParamVarint(value);
                    if (params.max_ack_delay_ms >= (1 << 14)) return error.TransportParameterError;
                },
                0x0c => {
                    if (value.len != 0) return error.TransportParameterError;
                    params.disable_active_migration = true;
                },
                0x0e => {
                    params.active_connection_id_limit = try decodeParamVarint(value);
                    if (params.active_connection_id_limit < 2) return error.TransportParameterError;
                },
                0x0f => params.initial_scid = try decodeParamCid(value),
                0x10 => params.retry_scid = try decodeParamCid(value),
                0x20 => params.max_datagram_frame_size = try decodeParamVarint(value),
                else => {},
            }
        }
        return params;
    }
};

fn writeVarintParam(out: []u8, pos: *usize, value: u64) Error!void {
    const n = varint.encode(out[pos.*..], value) catch |err| switch (err) {
        error.Truncated => return error.BufferTooSmall,
        else => return error.InvalidPacket,
    };
    pos.* += n;
}

fn appendParamRaw(out: []u8, pos: *usize, id: u64, value: []const u8) Error!void {
    try writeVarintParam(out, pos, id);
    const n = varint.encode(out[pos.*..], value.len) catch |err| switch (err) {
        error.Truncated => return error.BufferTooSmall,
        else => return error.InvalidPacket,
    };
    pos.* += n;
    if (value.len > out.len - pos.*) return error.BufferTooSmall;
    @memcpy(out[pos.*..][0..value.len], value);
    pos.* += value.len;
}

fn appendParamVarint(out: []u8, pos: *usize, id: u64, value: u64) Error!void {
    var buf: [8]u8 = undefined;
    const n = varint.encode(&buf, value) catch return error.TransportParameterError;
    try appendParamRaw(out, pos, id, buf[0..n]);
}

fn appendParamCid(out: []u8, pos: *usize, id: u64, cid: ?types.ConnectionId) Error!void {
    if (cid) |c| try appendParamRaw(out, pos, id, c.slice());
}

fn decodeParamVarint(value: []const u8) Error!u64 {
    if (value.len == 0) return error.InvalidPacket;
    var p: usize = 0;
    const v = varint.decodeAt(value, &p) catch return error.InvalidPacket;
    if (p != value.len) return error.InvalidPacket;
    return v;
}

fn decodeParamCid(value: []const u8) Error!?types.ConnectionId {
    if (value.len == 0) return null;
    if (value.len > types.max_cid_len) return error.TransportParameterError;
    const cid = types.ConnectionId.init(value) catch return error.TransportParameterError;
    return cid;
}

fn mergeRangeList(allocator: std.mem.Allocator, ranges: *std.ArrayList(streams.Range), start: u64, end: u64) Error!void {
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
        ranges.insert(allocator, i, .{ .start = merged_start, .end = merged_end }) catch return error.OutOfMemory;
        return;
    }
    ranges.items[i] = .{ .start = merged_start, .end = merged_end };
    if (j > i + 1) {
        const remove = j - (i + 1);
        std.mem.copyForwards(streams.Range, ranges.items[i + 1 ..], ranges.items[j..]);
        ranges.shrinkRetainingCapacity(ranges.items.len - remove);
    }
}

pub const ClientInitial = struct {
    version: u32,
    dcid: types.ConnectionId,
    scid: types.ConnectionId,
    token: []const u8,
    is_initial: bool,
};

pub fn parseClientInitial(datagram: []const u8) Error!ClientInitial {
    if (datagram.len < 7) return error.InvalidPacket;
    if ((datagram[0] & 0x80) == 0) return error.InvalidPacket;
    const version = std.mem.readInt(u32, datagram[1..5], .big);
    var pos: usize = 5;
    const dcid_len = datagram[pos];
    pos += 1;
    if (dcid_len > types.max_cid_len or dcid_len > datagram.len - pos) return error.InvalidPacket;
    const dcid = types.ConnectionId.init(datagram[pos .. pos + dcid_len]) catch return error.InvalidPacket;
    pos += dcid_len;
    if (pos >= datagram.len) return error.InvalidPacket;
    const scid_len = datagram[pos];
    pos += 1;
    if (scid_len > types.max_cid_len or scid_len > datagram.len - pos) return error.InvalidPacket;
    const scid = types.ConnectionId.init(datagram[pos .. pos + scid_len]) catch return error.InvalidPacket;
    pos += scid_len;
    if (version != types.Version.v1) {
        return .{ .version = version, .dcid = dcid, .scid = scid, .token = &.{}, .is_initial = false };
    }
    const type_bits: u2 = @truncate((datagram[0] >> 4) & 0x3);
    if (type_bits != 0) {
        return .{ .version = version, .dcid = dcid, .scid = scid, .token = &.{}, .is_initial = false };
    }
    const token_len = varint.decodeAt(datagram, &pos) catch return error.InvalidPacket;
    const tl = std.math.cast(usize, token_len) orelse return error.InvalidPacket;
    if (tl > datagram.len - pos) return error.InvalidPacket;
    const token = datagram[pos .. pos + tl];
    pos += tl;
    const length = varint.decodeAt(datagram, &pos) catch return error.InvalidPacket;
    const ll = std.math.cast(usize, length) orelse return error.InvalidPacket;
    if (ll < 17 or ll > datagram.len - pos) return error.InvalidPacket;
    return .{ .version = version, .dcid = dcid, .scid = scid, .token = token, .is_initial = true };
}

fn decodePacketNumber(largest: ?u64, truncated: u64, pn_len: usize) u64 {
    if (pn_len >= 8) return truncated;
    const pn_nbits: u6 = @intCast(pn_len * 8);
    const pn_win: u64 = @as(u64, 1) << pn_nbits;
    const pn_hwin = pn_win >> 1;
    const pn_mask = pn_win - 1;
    const expected: u64 = if (largest) |l| l + 1 else 0;
    var candidate = (expected & ~pn_mask) | (truncated & pn_mask);
    if (candidate + pn_hwin <= expected and candidate < ((1 << 62) - pn_win)) {
        candidate += pn_win;
    } else if (candidate > expected + pn_hwin and candidate >= pn_win) {
        candidate -= pn_win;
    }
    return candidate;
}

pub const PendingQueue = struct {
    pub const max_entries: usize = 8;
    pub const max_response_len: usize = 65537;

    pub const Entry = struct {
        stream_id: u64 = 0,
        response: []u8 = &.{},
        sent: usize = 0,
        reset: bool = false,
        error_code: u64 = 0,
    };

    allocator: ?std.mem.Allocator = null,
    entries: std.ArrayList(Entry) = .empty,
    dropped: usize = 0,

    pub fn deinit(self: *PendingQueue) void {
        if (self.allocator) |alloc| {
            for (self.entries.items) |entry| {
                if (entry.response.len > 0) alloc.free(entry.response);
            }
            self.entries.deinit(alloc);
        }
        self.entries = .empty;
        self.allocator = null;
    }

    pub fn pop(self: *PendingQueue) void {
        if (self.entries.items.len == 0) return;
        if (self.allocator) |alloc| {
            const first = self.entries.items[0];
            if (first.response.len > 0) alloc.free(first.response);
        }
        _ = self.entries.orderedRemove(0);
    }

    fn pushAnswer(self: *PendingQueue, stream_id: u64, response: []const u8, error_code: u64) bool {
        if (self.entries.items.len >= max_entries) return false;
        if (response.len > max_response_len) return false;
        const alloc = self.allocator orelse return false;
        const copy = alloc.dupe(u8, response) catch return false;
        self.entries.append(alloc, .{
            .stream_id = stream_id,
            .response = copy,
            .sent = 0,
            .reset = false,
            .error_code = error_code,
        }) catch {
            alloc.free(copy);
            return false;
        };
        return true;
    }

    fn pushReset(self: *PendingQueue, stream_id: u64, error_code: u64) bool {
        if (self.entries.items.len >= max_entries) return false;
        const alloc = self.allocator orelse return false;
        self.entries.append(alloc, .{
            .stream_id = stream_id,
            .reset = true,
            .error_code = error_code,
        }) catch return false;
        return true;
    }

    pub fn answer(self: *PendingQueue, stream_id: u64, response: []const u8, error_code: u64) void {
        if (!self.pushAnswer(stream_id, response, error_code)) {
            if (!self.pushReset(stream_id, error_code)) self.dropped += 1;
        }
    }

    pub fn resetStream(self: *PendingQueue, stream_id: u64, error_code: u64) void {
        if (!self.pushReset(stream_id, error_code)) self.dropped += 1;
    }
};

pub const Config = struct {
    is_server: bool = true,
    creds: *const tls.ServerCredentials,
    alpn: []const u8 = "doq",
    handler: Handler,
    local_cid: types.ConnectionId = .{},
    remote_cid: types.ConnectionId = .{},
    original_dcid: types.ConnectionId = .{},
    initial_dcid: types.ConnectionId = .{},
    retry_scid: ?types.ConnectionId = null,
    token: []const u8 = &.{},
    version: u32 = types.Version.v1,
    now: u64 = 0,
    idle_timeout_ns: u64 = 30 * std.time.ns_per_s,
    pto_ns: u64 = 1 * std.time.ns_per_s,
    close_timeout_ns: u64 = 3 * std.time.ns_per_s,
    max_datagram_size: usize = 1200,
    max_udp_payload_size: u64 = 1200,
    ack_delay_exponent: u64 = 3,
    max_ack_delay_ms: u64 = 25,
    max_streams_bidi: u64 = 16,
    max_streams_uni: u64 = 16,
    max_data: u64 = 1024 * 1024,
    max_stream_data_bidi_local: u64 = 128 * 1024,
    max_stream_data_bidi_remote: u64 = 128 * 1024,
    max_stream_data_uni: u64 = 16 * 1024,
    peer_max_data: u64 = 1024 * 1024,
    peer_max_streams_bidi: u64 = 16,
    peer_max_streams_uni: u64 = 16,
    peer_max_stream_data_bidi_local: u64 = 128 * 1024,
    peer_max_stream_data_bidi_remote: u64 = 128 * 1024,
    peer_max_stream_data_uni: u64 = 16 * 1024,
    send_queue_limit: usize = 64 * 1024,
    max_datagram_frame_size: u64 = 0,
    peer_max_datagram_frame_size: u64 = 0,
    max_crypto_buffer: usize = 32 * 1024,
};

const OpenedPacket = struct {
    space: types.PacketNumberSpace,
    pn: u64,
    payload_len: usize,
    consumed: usize,
    token: []const u8 = &.{},
};

const SpaceState = struct {
    next_pn: u64 = 0,
    recv_ranges: std.ArrayList(streams.Range) = .empty,
    largest_recv: ?u64 = null,
    largest_acked: ?u64 = null,
    ack_needed: bool = false,
    sent: std.ArrayList(SentPacket) = .empty,
};

const KeySet = struct {
    rx: ?crypto.PacketKeys = null,
    tx: ?crypto.PacketKeys = null,
    prev_rx: ?crypto.PacketKeys = null,
    prev_rx_until: u64 = 0,
};

const CryptoState = struct {
    allocator: std.mem.Allocator,
    send: std.ArrayList(u8) = .empty,
    send_sent: u64 = 0,
    recv: streams.Reassembler,
    pending_ranges: std.ArrayList(streams.Range) = .empty,

    fn init(allocator: std.mem.Allocator, max_size: usize) CryptoState {
        return .{ .allocator = allocator, .recv = streams.Reassembler.initWithLimit(allocator, max_size) };
    }

    fn deinit(self: *CryptoState) void {
        self.send.deinit(self.allocator);
        self.recv.deinit();
        self.pending_ranges.deinit(self.allocator);
    }
};

const QueuedFrame = union(enum) {
    ping,
    handshake_done,
    max_data: u64,
    max_stream_data: struct { stream_id: u64, value: u64 },
    max_streams: struct { bidi: bool, value: u64 },
    reset_stream: struct { stream_id: u64, error_code: u64, final_size: u64 },
    stop_sending: struct { stream_id: u64, error_code: u64 },
    connection_close: struct { error_code: u64, frame_type: ?u64, is_application: bool },
    path_response: [8]u8,
    datagram: struct { slot: usize },
};

const SentFrame = union(enum) {
    crypto: struct { offset: u64, len: u64 },
    stream: struct { stream_id: u64, offset: u64, len: u64, fin: bool },
    datagram: struct { slot: usize },
    control: QueuedFrame,
};

const max_recv_ranges: usize = 32;
const max_datagram_slots: usize = 64;
pub const max_sent_packets: usize = 32;

fn satAddDeadline(a: u64, b: u64) u64 {
    return std.math.add(u64, a, b) catch types.max_varint;
}

const SentPacket = struct {
    pn: u64 = 0,
    sent_at: u64 = 0,
    ack_eliciting: bool = false,
    frames: [8]SentFrame = undefined,
    frame_count: u8 = 0,
};

pub const SENT_PACKET_BYTES: usize = @sizeOf(SentPacket);

const StreamRef = struct {
    stream_id: u64,
    offset: u64,
    len: u64,
    fin: bool,
};

pub const Connection = struct {
    allocator: std.mem.Allocator,
    is_server: bool = true,
    handler: Handler,
    tls: *tls.TlsSession = undefined,
    state: State = .idle,
    version: u32 = types.Version.v1,
    local_cid: types.ConnectionId = .{},
    remote_cid: types.ConnectionId = .{},
    original_dcid: types.ConnectionId = .{},
    retry_scid: ?types.ConnectionId = null,
    token: [256]u8 = undefined,
    token_len: usize = 0,
    pending: PendingQueue = .{},
    stream_table: streams.StreamTable = undefined,
    keys: [3]KeySet = .{ .{}, .{}, .{} },
    crypto: [3]CryptoState = undefined,
    spaces: [3]SpaceState = .{ .{}, .{}, .{} },
    pending_control: [3]std.ArrayList(QueuedFrame) = .{ .empty, .empty, .empty },
    pending_stream: std.ArrayList(StreamRef) = .empty,
    datagrams: std.ArrayList(?[]u8) = .empty,
    rx_datagram: std.ArrayList(u8) = .empty,
    rx_datagram_present: bool = false,
    local_params_buf: [256]u8 = undefined,
    local_params_len: usize = 0,
    remote_params: ?TransportParams = null,
    idle_timeout_ns: u64 = 30 * std.time.ns_per_s,
    pto_ns: u64 = 1 * std.time.ns_per_s,
    close_timeout_ns: u64 = 3 * std.time.ns_per_s,
    max_datagram_size: usize = 1200,
    max_crypto_buffer: usize = 32 * 1024,
    peer_max_datagram_frame_size: u64 = 0,
    now: u64 = 0,
    last_activity: u64 = 0,
    pto_deadline: ?u64 = null,
    pto_count: u32 = 0,
    closing_started: ?u64 = null,
    draining_started: ?u64 = null,
    expired: bool = false,
    handshake_notified: bool = false,
    close_notified: bool = false,
    close_queued: bool = false,
    control_dropped: usize = 0,
    close_error: u64 = 0,
    close_frame_type: ?u64 = null,
    close_is_application: bool = false,
    close_reason: [256]u8 = undefined,
    close_reason_len: usize = 0,
    tls_alert: ?u8 = null,
    unsupported_version: bool = false,
    rx_plain: []u8 = &.{},
    tx_plain: []u8 = &.{},

    pub fn init(allocator: std.mem.Allocator, cfg: Config) Error!*Connection {
        if (cfg.token.len > 256) return error.BufferTooSmall;
        if (cfg.max_udp_payload_size < 1200) return error.TransportParameterError;
        const self = allocator.create(Connection) catch return error.OutOfMemory;
        errdefer allocator.destroy(self);
        self.* = .{
            .allocator = allocator,
            .is_server = cfg.is_server,
            .handler = cfg.handler,
            .state = .idle,
            .version = cfg.version,
            .local_cid = cfg.local_cid,
            .remote_cid = cfg.remote_cid,
            .original_dcid = cfg.original_dcid,
            .retry_scid = cfg.retry_scid,
            .token_len = cfg.token.len,
            .stream_table = streams.StreamTable.init(allocator, .{
                .is_server = cfg.is_server,
                .max_streams_bidi = cfg.max_streams_bidi,
                .max_streams_uni = cfg.max_streams_uni,
                .peer_max_streams_bidi = cfg.peer_max_streams_bidi,
                .peer_max_streams_uni = cfg.peer_max_streams_uni,
                .max_data = cfg.max_data,
                .peer_max_data = cfg.peer_max_data,
                .max_stream_data_bidi_local = cfg.max_stream_data_bidi_local,
                .max_stream_data_bidi_remote = cfg.max_stream_data_bidi_remote,
                .max_stream_data_uni = cfg.max_stream_data_uni,
                .peer_max_stream_data_bidi_local = cfg.peer_max_stream_data_bidi_local,
                .peer_max_stream_data_bidi_remote = cfg.peer_max_stream_data_bidi_remote,
                .peer_max_stream_data_uni = cfg.peer_max_stream_data_uni,
                .send_queue_limit = cfg.send_queue_limit,
            }),
            .idle_timeout_ns = cfg.idle_timeout_ns,
            .pto_ns = cfg.pto_ns,
            .close_timeout_ns = cfg.close_timeout_ns,
            .max_datagram_size = cfg.max_datagram_size,
            .max_crypto_buffer = cfg.max_crypto_buffer,
            .peer_max_datagram_frame_size = cfg.peer_max_datagram_frame_size,
            .now = cfg.now,
            .last_activity = cfg.now,
        };
        if (cfg.token.len > 0) @memcpy(self.token[0..cfg.token.len], cfg.token);
        self.pending.allocator = allocator;
        var cleaned = false;
        errdefer if (!cleaned) {
            for (0..3) |i| {
                self.pending_control[i].deinit(allocator);
                self.spaces[i].recv_ranges.deinit(allocator);
                self.spaces[i].sent.deinit(allocator);
            }
            self.pending.deinit();
            self.pending_stream.deinit(allocator);
            self.deinitDatagrams();
            self.rx_datagram.deinit(allocator);
            self.stream_table.deinit();
        };
        for (0..3) |i| self.crypto[i] = CryptoState.init(allocator, cfg.max_crypto_buffer);
        errdefer for (0..3) |i| self.crypto[i].deinit();
        self.rx_plain = allocator.alloc(u8, types.max_udp_payload_size) catch return error.OutOfMemory;
        errdefer allocator.free(self.rx_plain);
        self.tx_plain = allocator.alloc(u8, cfg.max_datagram_size) catch return error.OutOfMemory;
        errdefer allocator.free(self.tx_plain);
        const key_dcid = if (cfg.initial_dcid.len > 0) cfg.initial_dcid else cfg.original_dcid;
        const secrets = crypto.deriveInitialSecrets(key_dcid.slice()) catch return error.InvalidPacket;
        const client_keys = crypto.derivePacketKeys(&secrets.client, .aes_128_gcm_sha256) catch return error.CryptoError;
        const server_keys = crypto.derivePacketKeys(&secrets.server, .aes_128_gcm_sha256) catch return error.CryptoError;
        if (cfg.is_server) {
            self.keys[0].rx = client_keys;
            self.keys[0].tx = server_keys;
        } else {
            self.keys[0].rx = server_keys;
            self.keys[0].tx = client_keys;
        }
        const local_tp = TransportParams{
            .original_dcid = if (cfg.original_dcid.len > 0) cfg.original_dcid else null,
            .max_idle_timeout_ms = cfg.idle_timeout_ns / std.time.ns_per_ms,
            .max_udp_payload_size = cfg.max_udp_payload_size,
            .initial_max_data = cfg.max_data,
            .initial_max_stream_data_bidi_local = cfg.max_stream_data_bidi_local,
            .initial_max_stream_data_bidi_remote = cfg.max_stream_data_bidi_remote,
            .initial_max_stream_data_uni = cfg.max_stream_data_uni,
            .initial_max_streams_bidi = cfg.max_streams_bidi,
            .initial_max_streams_uni = cfg.max_streams_uni,
            .ack_delay_exponent = cfg.ack_delay_exponent,
            .max_ack_delay_ms = cfg.max_ack_delay_ms,
            .disable_active_migration = true,
            .active_connection_id_limit = 2,
            .initial_scid = cfg.local_cid,
            .retry_scid = cfg.retry_scid,
            .max_datagram_frame_size = cfg.max_datagram_frame_size,
        };
        self.local_params_len = try local_tp.encode(&self.local_params_buf);
        const host = tls.Host{
            .ptr = @ptrCast(self),
            .onCryptoData = &Connection.hostCryptoData,
            .onSecret = &Connection.hostSecret,
            .onRemoteTransportParams = &Connection.hostRemoteParams,
            .onAlert = &Connection.hostAlert,
        };
        self.tls = tls.TlsSession.init(allocator, cfg.creds, cfg.alpn, host, self.local_params_buf[0..self.local_params_len]) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.HandshakeFailed,
        };
        cleaned = true;
        return self;
    }

    pub fn deinit(self: *Connection) void {
        self.tls.deinit();
        for (0..3) |i| {
            self.crypto[i].deinit();
            self.pending_control[i].deinit(self.allocator);
            self.spaces[i].recv_ranges.deinit(self.allocator);
            self.spaces[i].sent.deinit(self.allocator);
        }
        self.pending.deinit();
        self.pending_stream.deinit(self.allocator);
        self.deinitDatagrams();
        self.rx_datagram.deinit(self.allocator);
        self.stream_table.deinit();
        if (self.rx_plain.len > 0) self.allocator.free(self.rx_plain);
        if (self.tx_plain.len > 0) self.allocator.free(self.tx_plain);
        const allocator = self.allocator;
        allocator.destroy(self);
    }

    pub fn receive(self: *Connection, datagram: []const u8, now: u64) Error!void {
        if (datagram.len == 0) return;
        self.now = now;
        if (self.state == .draining) return;
        if (self.state == .closing) {
            const opened = self.openProtectedPacket(datagram, self.rx_plain) catch {
                try self.queueCloseFrame();
                return;
            };
            self.processPayload(opened.space, self.rx_plain[0..opened.payload_len], now) catch {};
            if (self.state == .closing) try self.queueCloseFrame();
            return;
        }
        var pos: usize = 0;
        while (pos < datagram.len) {
            const pkt = datagram[pos..];
            if (pkt.len == 0) break;
            if ((pkt[0] & 0x80) != 0) {
                if (pkt.len < 7) return error.InvalidPacket;
                const version = std.mem.readInt(u32, pkt[1..5], .big);
                if (version != types.Version.v1) {
                    self.version = version;
                    self.unsupported_version = true;
                    return error.UnsupportedVersion;
                }
                const type_bits: u2 = @truncate((pkt[0] >> 4) & 0x3);
                if (type_bits == 1 or type_bits == 3) return error.UnsupportedPacket;
            }
            const opened = try self.openProtectedPacket(pkt, self.rx_plain);
            if (opened.space == .initial and opened.token.len > 0 and self.token_len == 0 and opened.token.len <= self.token.len) {
                @memcpy(self.token[0..opened.token.len], opened.token);
                self.token_len = opened.token.len;
            }
            const space_index = @backingInt(opened.space);
            if (self.state == .idle and opened.space == .initial) self.state = .initial;
            if (self.spaceContains(space_index, opened.pn)) {
                pos += opened.consumed;
                continue;
            }
            self.last_activity = now;
            try self.recordReceivedPn(space_index, opened.pn);
            try self.processPayload(opened.space, self.rx_plain[0..opened.payload_len], now);
            pos += opened.consumed;
            if (self.state == .draining) return;
        }
        if (self.state == .closing) try self.queueCloseFrame();
    }

    fn encodeProtectedPacket(self: *Connection, space: types.PacketNumberSpace, pn: u64, payload: []const u8, out: []u8) Error!usize {
        const index = @backingInt(space);
        const keys = if (self.keys[index].tx) |*k| k else return error.NoKeys;
        const pn_len: usize = 4;
        const long = space != .application;
        if (long) {
            const length = pn_len + payload.len + 16;
            const len_enc = varint.encodedLen(length) catch return error.BufferTooSmall;
            const is_initial = space == .initial;
            const header_len = 1 + 4 + 1 + self.remote_cid.len + 1 + self.local_cid.len + (if (is_initial) @as(usize, 1) else 0) + len_enc + pn_len;
            if (out.len < header_len + payload.len + 16) return error.BufferTooSmall;
            var p: usize = 0;
            out[p] = (if (is_initial) @as(u8, 0xc0) else @as(u8, 0xe0)) | @as(u8, @intCast(pn_len - 1));
            p += 1;
            std.mem.writeInt(u32, out[p..][0..4], types.Version.v1, .big);
            p += 4;
            out[p] = self.remote_cid.len;
            p += 1;
            @memcpy(out[p..][0..self.remote_cid.len], self.remote_cid.slice());
            p += self.remote_cid.len;
            out[p] = self.local_cid.len;
            p += 1;
            @memcpy(out[p..][0..self.local_cid.len], self.local_cid.slice());
            p += self.local_cid.len;
            if (is_initial) {
                out[p] = 0;
                p += 1;
            }
            p += varint.encode(out[p..], length) catch return error.BufferTooSmall;
            const pn_offset = p;
            std.mem.writeInt(u32, out[p..][0..4], @truncate(pn), .big);
            p += pn_len;
            const tagged_len = crypto.encryptPayload(keys, pn, out[0..p], payload, out[p..]) catch return error.CryptoError;
            const total = p + tagged_len;
            const sample: [16]u8 = out[pn_offset + 4 ..][0..16].*;
            const mask = crypto.headerProtectionMask(keys, &sample) catch return error.CryptoError;
            out[0] ^= mask[0] & 0x0f;
            for (0..pn_len) |i| out[pn_offset + i] ^= mask[1 + i];
            return total;
        }
        const header_len = 1 + self.remote_cid.len + pn_len;
        if (out.len < header_len + payload.len + 16) return error.BufferTooSmall;
        var p: usize = 0;
        out[p] = 0x40 | @as(u8, @intCast(pn_len - 1));
        p += 1;
        @memcpy(out[p..][0..self.remote_cid.len], self.remote_cid.slice());
        p += self.remote_cid.len;
        const pn_offset = p;
        std.mem.writeInt(u32, out[p..][0..4], @truncate(pn), .big);
        p += pn_len;
        const tagged_len = crypto.encryptPayload(keys, pn, out[0..p], payload, out[p..]) catch return error.CryptoError;
        const total = p + tagged_len;
        const sample: [16]u8 = out[pn_offset + 4 ..][0..16].*;
        const mask = crypto.headerProtectionMask(keys, &sample) catch return error.CryptoError;
        out[0] ^= mask[0] & 0x1f;
        for (0..pn_len) |i| out[pn_offset + i] ^= mask[1 + i];
        return total;
    }

    fn openProtectedPacket(self: *Connection, packet: []const u8, out_plain: []u8) Error!OpenedPacket {
        if (packet.len < 1) return error.InvalidPacket;
        const long = (packet[0] & 0x80) != 0;
        var space: types.PacketNumberSpace = .application;
        var pn_offset: usize = 0;
        var packet_end: usize = packet.len;
        var token_slice: []const u8 = &.{};
        if (long) {
            if (packet.len < 7) return error.InvalidPacket;
            const version = std.mem.readInt(u32, packet[1..5], .big);
            if (version != types.Version.v1) return error.UnsupportedVersion;
            const type_bits: u2 = @truncate((packet[0] >> 4) & 0x3);
            if (type_bits == 1 or type_bits == 3) return error.UnsupportedPacket;
            space = if (type_bits == 0) .initial else .handshake;
            var p: usize = 5;
            const dcid_len = packet[p];
            p += 1;
            if (dcid_len > types.max_cid_len or dcid_len > packet.len - p) return error.InvalidPacket;
            const dcid = types.ConnectionId.init(packet[p .. p + dcid_len]) catch return error.InvalidPacket;
            if (!dcid.eql(&self.local_cid)) return error.InvalidPacket;
            p += dcid_len;
            if (p >= packet.len) return error.InvalidPacket;
            const scid_len = packet[p];
            p += 1;
            if (scid_len > types.max_cid_len or scid_len > packet.len - p) return error.InvalidPacket;
            p += scid_len;
            if (space == .initial) {
                const token_len = varint.decodeAt(packet, &p) catch return error.InvalidPacket;
                const tl = std.math.cast(usize, token_len) orelse return error.InvalidPacket;
                if (tl > packet.len - p) return error.InvalidPacket;
                token_slice = packet[p .. p + tl];
                p += tl;
            }
            const length = varint.decodeAt(packet, &p) catch return error.InvalidPacket;
            const ll = std.math.cast(usize, length) orelse return error.InvalidPacket;
            if (ll < 17 or ll > packet.len - p) return error.InvalidPacket;
            pn_offset = p;
            packet_end = p + ll;
        } else {
            const dcid_len: usize = self.local_cid.len;
            const header_prefix: usize = 1 + dcid_len;
            if (packet.len <= header_prefix + 4 + 16) return error.InvalidPacket;
            if (dcid_len > 0 and !std.mem.eql(u8, packet[1..header_prefix], self.local_cid.slice())) return error.InvalidPacket;
            pn_offset = header_prefix;
            packet_end = packet.len;
        }
        if (pn_offset + 20 > packet_end or pn_offset + 20 > packet.len) return error.InvalidPacket;
        const index = @backingInt(space);
        const keyset = &self.keys[index];
        const current = if (keyset.rx) |*k| k else return error.NoKeys;
        const primary = self.decryptPacketWithKeys(current, packet, long, pn_offset, packet_end, index, out_plain) catch |err| blk: {
            if (err == error.OutOfMemory) return err;
            if (keyset.prev_rx) |*old| {
                if (self.now <= keyset.prev_rx_until) {
                    if (self.decryptPacketWithKeys(old, packet, long, pn_offset, packet_end, index, out_plain)) |ok| break :blk ok else |old_err| {
                        if (old_err == error.OutOfMemory) return old_err;
                    }
                }
            }
            return err;
        };
        return .{
            .space = space,
            .pn = primary.pn,
            .payload_len = primary.payload_len,
            .consumed = if (long) packet_end else packet.len,
            .token = token_slice,
        };
    }

    const DecryptedPacket = struct {
        pn: u64,
        payload_len: usize,
    };

    fn decryptPacketWithKeys(self: *Connection, keys: *const crypto.PacketKeys, packet: []const u8, long: bool, pn_offset: usize, packet_end: usize, index: usize, out_plain: []u8) Error!DecryptedPacket {
        const sample: [16]u8 = packet[pn_offset + 4 ..][0..16].*;
        const mask = crypto.headerProtectionMask(keys, &sample) catch return error.CryptoError;
        const first = packet[0] ^ (mask[0] & (if (long) @as(u8, 0x0f) else @as(u8, 0x1f)));
        const pn_len: usize = @as(usize, first & 0x03) + 1;
        if (pn_offset + pn_len + 16 > packet_end) return error.InvalidPacket;
        var inline_header: [128]u8 = undefined;
        const header_len = pn_offset + pn_len;
        const allocate_header = header_len > inline_header.len;
        const header = if (allocate_header) try self.allocator.alloc(u8, header_len) else inline_header[0..header_len];
        defer if (allocate_header) self.allocator.free(header);
        @memcpy(header[0..pn_offset], packet[0..pn_offset]);
        header[0] = first;
        var truncated: u64 = 0;
        for (0..pn_len) |i| {
            const b = packet[pn_offset + i] ^ mask[1 + i];
            header[pn_offset + i] = b;
            truncated = (truncated << 8) | b;
        }
        const pn = decodePacketNumber(self.spaces[index].largest_recv, truncated, pn_len);
        const dec_len = crypto.decryptPayload(keys, pn, header[0 .. pn_offset + pn_len], packet[pn_offset + pn_len .. packet_end], out_plain) catch return error.DecryptionFailed;
        return .{ .pn = pn, .payload_len = dec_len };
    }

    const BuiltFrames = struct {
        len: usize = 0,
        frames: [8]SentFrame = undefined,
        frame_count: u8 = 0,
        ack_eliciting: bool = false,
    };

    pub fn flush(self: *Connection, out: []u8, now: u64) Error!?usize {
        self.now = now;
        if (self.state == .draining) return null;
        if (self.state != .closing) {
            if (self.handler.flush) |f| f(self.handler.ptr, self, now);
            try self.drainPending();
        } else if (!self.close_queued) {
            try self.queueCloseFrame();
        }
        var candidates: [3]usize = undefined;
        var count: usize = 0;
        if (self.state == .closing) {
            for (0..3) |idx| {
                if (self.keys[idx].tx != null and self.pending_control[idx].items.len > 0) {
                    candidates[count] = idx;
                    count += 1;
                }
            }
        } else {
            for (0..3) |idx| {
                if (self.keys[idx].tx == null) continue;
                if (idx == 2 and self.state != .established) continue;
                if (self.spaceHasWork(idx)) {
                    candidates[count] = idx;
                    count += 1;
                }
            }
        }
        if (count == 0) return null;
        const cap = @min(out.len, self.max_datagram_size);
        if (cap == 0) return error.BufferTooSmall;
        const contains_initial = candidates[0] == 0;
        var written: usize = 0;
        for (0..count) |ci| {
            const idx = candidates[ci];
            const is_last = ci + 1 == count;
            var pad_to: ?usize = null;
            if (is_last and contains_initial and written < types.min_initial_datagram_size) {
                const target = @min(@as(usize, types.min_initial_datagram_size), cap);
                if (target > written) pad_to = target - written;
            }
            const pkt_len = try self.buildSpacePacket(idx, out[written..cap], pad_to);
            if (pkt_len == 0) continue;
            written += pkt_len;
            if (written >= cap) break;
        }
        if (written == 0) return null;
        return written;
    }

    fn spaceHasWork(self: *const Connection, idx: usize) bool {
        const space = &self.spaces[idx];
        if (space.ack_needed and space.largest_recv != null) return true;
        if (self.pending_control[idx].items.len > 0) return true;
        const cs = &self.crypto[idx];
        if (cs.send_sent < cs.send.items.len) return true;
        if (cs.pending_ranges.items.len > 0) return true;
        if (idx == 2) {
            if (self.pending_stream.items.len > 0) return true;
            for (self.stream_table.streams.items) |stream| {
                if (stream.send_sent < stream.send_offset) return true;
                if (stream.send_fin_queued and !stream.send_fin_sent) return true;
            }
        }
        return false;
    }

    fn drainPending(self: *Connection) Error!void {
        while (self.pending.entries.items.len > 0) {
            const entry = self.pending.entries.items[0];
            if (entry.reset) {
                const res = self.stream_table.resetLocalStream(entry.stream_id, entry.error_code) catch {
                    self.pending.pop();
                    continue;
                };
                if (res.first) {
                    try self.queueControl(2, .{ .reset_stream = .{
                        .stream_id = entry.stream_id,
                        .error_code = entry.error_code,
                        .final_size = res.final_size,
                    } });
                }
                self.pending.pop();
                continue;
            }
            const remaining = entry.response[entry.sent..];
            const res = self.stream_table.writeStream(entry.stream_id, &.{remaining}, true) catch {
                self.pending.pop();
                continue;
            };
            self.pending.entries.items[0].sent += res.written;
            if (res.status == .ok) {
                self.pending.pop();
                continue;
            }
            break;
        }
    }

    fn packetHeaderOverhead(self: *const Connection, index: usize, payload_len: usize) usize {
        if (index == 2) return 1 + self.remote_cid.len + 4 + 16;
        const length = 4 + payload_len + 16;
        const len_enc = varint.encodedLen(@intCast(length)) catch 8;
        const is_initial = index == 0;
        return 1 + 4 + 1 + self.remote_cid.len + 1 + self.local_cid.len + (if (is_initial) @as(usize, 1) else 0) + len_enc + 4 + 16;
    }

    fn paddedPayloadLen(self: *Connection, index: usize, base_len: usize, target_total: usize, out_len: usize) usize {
        var plen = base_len;
        if (target_total <= self.packetHeaderOverhead(index, plen) + plen) return base_len;
        var iter: usize = 0;
        while (iter < 8) : (iter += 1) {
            const total = self.packetHeaderOverhead(index, plen) + plen;
            if (total >= target_total) break;
            plen += target_total - total;
            if (plen > self.tx_plain.len) {
                plen = self.tx_plain.len;
                break;
            }
        }
        while (plen > base_len and self.packetHeaderOverhead(index, plen) + plen > out_len) : (plen -= 1) {}
        return plen;
    }

    fn buildSpacePacket(self: *Connection, index: usize, out: []u8, pad_to_total: ?usize) Error!usize {
        const space: types.PacketNumberSpace = @fromBackingInt(@intCast(index));
        const reserve: usize = if (index == 2) 64 else 128;
        if (out.len <= reserve) return 0;
        const payload_cap = @min(self.tx_plain.len, out.len - reserve);
        var built = try self.buildFrames(index, self.tx_plain[0..payload_cap]);
        if (built.len == 0) return 0;
        var plen = built.len;
        if (pad_to_total) |target_total| {
            const new_len = self.paddedPayloadLen(index, built.len, target_total, out.len);
            if (new_len > plen) {
                @memset(self.tx_plain[plen..new_len], 0);
                plen = new_len;
            }
        }
        const pn = self.spaces[index].next_pn;
        const pkt_len = try self.encodeProtectedPacket(space, pn, self.tx_plain[0..plen], out);
        self.spaces[index].next_pn += 1;
        if (built.ack_eliciting) {
            var pkt = SentPacket{
                .pn = pn,
                .sent_at = self.now,
                .ack_eliciting = true,
                .frame_count = built.frame_count,
            };
            if (built.frame_count > 0) @memcpy(pkt.frames[0..built.frame_count], built.frames[0..built.frame_count]);
            const sent = &self.spaces[index].sent;
            if (sent.capacity == 0) try sent.ensureTotalCapacityPrecise(self.allocator, max_sent_packets);
            if (sent.items.len >= max_sent_packets) {
                _ = try self.requeueSentPacket(index, sent.items[0]);
                _ = sent.orderedRemove(0);
            }
            try sent.append(self.allocator, pkt);
            if (self.pto_deadline == null) {
                self.pto_deadline = std.math.add(u64, self.now, self.pto_ns) catch types.max_varint;
                self.pto_count = 0;
            }
        }
        return pkt_len;
    }

    fn buildAckFrame(self: *Connection, index: usize, remaining_buf: []u8) ?frame.AckFrame {
        const ranges = self.spaces[index].recv_ranges.items;
        if (ranges.len == 0) return null;
        const last = ranges[ranges.len - 1];
        const largest = last.end - 1;
        const first_range = largest - last.start;
        var pos: usize = 0;
        var encoded: usize = 0;
        var prev_smallest = last.start;
        var k: usize = ranges.len - 1;
        while (k > 0) {
            k -= 1;
            const cur = ranges[k];
            const cur_largest = cur.end - 1;
            const gap = prev_smallest - cur_largest - 2;
            const range_len = cur_largest - cur.start;
            const gap_n = varint.encodedLen(gap) catch break;
            const range_n = varint.encodedLen(range_len) catch break;
            if (gap_n + range_n > remaining_buf.len - pos) break;
            pos += varint.encode(remaining_buf[pos..], gap) catch break;
            pos += varint.encode(remaining_buf[pos..], range_len) catch break;
            encoded += 1;
            prev_smallest = cur.start;
        }
        return .{
            .largest_ack = largest,
            .ack_delay = 0,
            .first_ack_range = first_range,
            .range_count = @intCast(encoded),
            .ecn_counts = null,
            .remaining = remaining_buf[0..pos],
        };
    }

    fn cryptoSlice(self: *const Connection, index: usize, offset: u64, len: usize) ?[]const u8 {
        const cs = &self.crypto[index];
        const start = std.math.cast(usize, offset) orelse return null;
        if (start > cs.send.items.len or len > cs.send.items.len - start) return null;
        return cs.send.items[start .. start + len];
    }

    fn queuedToFrame(self: *Connection, qf: QueuedFrame) ?frame.Frame {
        return switch (qf) {
            .ping => .ping,
            .handshake_done => .handshake_done,
            .max_data => |v| .{ .max_data = v },
            .max_stream_data => |m| .{ .max_stream_data = .{ .stream_id = m.stream_id, .max_stream_data = m.value } },
            .max_streams => |m| .{ .max_streams = .{ .bidi = m.bidi, .max_streams = m.value } },
            .reset_stream => |r| .{ .reset_stream = .{ .stream_id = r.stream_id, .error_code = r.error_code, .final_size = r.final_size } },
            .stop_sending => |s| .{ .stop_sending = .{ .stream_id = s.stream_id, .error_code = s.error_code } },
            .connection_close => |c| .{ .connection_close = .{
                .error_code = c.error_code,
                .frame_type = if (c.is_application) null else (c.frame_type orelse 0),
                .reason = self.close_reason[0..self.close_reason_len],
                .is_application = c.is_application,
            } },
            .path_response => |data| .{ .path_response = data },
            .datagram => null,
        };
    }

    fn buildFrames(self: *Connection, index: usize, out: []u8) Error!BuiltFrames {
        var built = BuiltFrames{};
        var pos: usize = 0;
        const closing = self.state == .closing;
        if (!closing) {
            if (self.spaces[index].ack_needed and self.spaces[index].largest_recv != null) {
                var remaining_buf: [256]u8 = undefined;
                if (self.buildAckFrame(index, &remaining_buf)) |ack_frame| {
                    var ack = ack_frame;
                    var need = frame.encodedLen(.{ .ack = ack }) catch 0;
                    if (need == 0 or need > out.len - pos) {
                        ack = .{
                            .largest_ack = ack.largest_ack,
                            .ack_delay = 0,
                            .first_ack_range = ack.first_ack_range,
                            .range_count = 0,
                            .ecn_counts = null,
                            .remaining = &.{},
                        };
                        need = frame.encodedLen(.{ .ack = ack }) catch 0;
                    }
                    if (need != 0 and need <= out.len - pos) {
                        const ack_len = frame.encode(out[pos..], .{ .ack = ack }) catch 0;
                        if (ack_len > 0) {
                            pos += ack_len;
                            self.spaces[index].ack_needed = false;
                        }
                    }
                }
            }
            while (built.frame_count < built.frames.len) {
                const cs = &self.crypto[index];
                if (cs.pending_ranges.items.len == 0) break;
                const range = cs.pending_ranges.items[0];
                const len_u64 = range.end - range.start;
                const len = std.math.cast(usize, len_u64) orelse break;
                const slice = self.cryptoSlice(index, range.start, len) orelse {
                    _ = self.crypto[index].pending_ranges.orderedRemove(0);
                    continue;
                };
                const f = frame.Frame{ .crypto = .{ .offset = range.start, .data = slice } };
                const need = frame.encodedLen(f) catch break;
                if (need > out.len - pos) break;
                pos += frame.encode(out[pos..], f) catch break;
                built.ack_eliciting = true;
                built.frames[built.frame_count] = .{ .crypto = .{ .offset = range.start, .len = len_u64 } };
                built.frame_count += 1;
                _ = self.crypto[index].pending_ranges.orderedRemove(0);
            }
            if (built.frame_count < built.frames.len) {
                const cs = &self.crypto[index];
                const total_len = cs.send.items.len;
                if (cs.send_sent < total_len and out.len > pos + 32) {
                    const offset = cs.send_sent;
                    const start: usize = @intCast(offset);
                    const avail = total_len - start;
                    var take = @min(avail, out.len - pos - 32);
                    while (take > 0) {
                        const slice = cs.send.items[start .. start + take];
                        const need = frame.encodedLen(.{ .crypto = .{ .offset = offset, .data = slice } }) catch break;
                        if (need <= out.len - pos) break;
                        take -= 1;
                    }
                    if (take > 0) {
                        const slice = cs.send.items[start .. start + take];
                        const f = frame.Frame{ .crypto = .{ .offset = offset, .data = slice } };
                        pos += frame.encode(out[pos..], f) catch 0;
                        cs.send_sent = offset + @as(u64, @intCast(take));
                        built.ack_eliciting = true;
                        built.frames[built.frame_count] = .{ .crypto = .{ .offset = offset, .len = @intCast(take) } };
                        built.frame_count += 1;
                    }
                }
            }
            if (index == 2 and self.state == .established) {
                while (built.frame_count < built.frames.len and self.pending_stream.items.len > 0) {
                    const ref = self.pending_stream.items[0];
                    const len: usize = @intCast(ref.len);
                    const slice = self.stream_table.resolveSendSlice(ref.stream_id, ref.offset, len) catch {
                        _ = self.pending_stream.orderedRemove(0);
                        continue;
                    };
                    const f = frame.Frame{ .stream = .{
                        .stream_id = ref.stream_id,
                        .offset = ref.offset,
                        .data = slice,
                        .fin = ref.fin,
                    } };
                    const need = frame.encodedLen(f) catch break;
                    if (need > out.len - pos) break;
                    pos += frame.encode(out[pos..], f) catch break;
                    built.ack_eliciting = true;
                    built.frames[built.frame_count] = .{ .stream = .{
                        .stream_id = ref.stream_id,
                        .offset = ref.offset,
                        .len = ref.len,
                        .fin = ref.fin,
                    } };
                    built.frame_count += 1;
                    _ = self.pending_stream.orderedRemove(0);
                }
                var stream_index: usize = 0;
                while (stream_index < self.stream_table.streams.items.len and built.frame_count < built.frames.len) {
                    const stream_id = self.stream_table.streams.items[stream_index].id;
                    stream_index += 1;
                    const has_data = blk: {
                        const stream = self.stream_table.get(stream_id) orelse break :blk false;
                        break :blk stream.send_offset > stream.send_sent;
                    };
                    const has_fin = blk: {
                        const stream = self.stream_table.get(stream_id) orelse break :blk false;
                        break :blk stream.send_fin_queued and !stream.send_fin_sent;
                    };
                    if (!has_data and !has_fin) continue;
                    const remaining_budget = out.len - pos;
                    var max_chunk: usize = 0;
                    if (has_data) {
                        if (remaining_budget <= 25) break;
                        const stream = self.stream_table.get(stream_id) orelse continue;
                        const avail: usize = @intCast(stream.send_offset - stream.send_sent);
                        max_chunk = @min(avail, remaining_budget - 25);
                    } else if (remaining_budget < 3) {
                        break;
                    }
                    var chunk = self.stream_table.takeSendChunk(stream_id, max_chunk) orelse continue;
                    if (chunk.data.len == 0 and !chunk.fin) continue;
                    while (chunk.data.len > 0) {
                        const f = frame.Frame{ .stream = .{ .stream_id = stream_id, .offset = chunk.offset, .data = chunk.data, .fin = chunk.fin } };
                        const need = frame.encodedLen(f) catch break;
                        if (need <= remaining_budget) break;
                        const excess = need - remaining_budget;
                        if (excess >= chunk.data.len) break;
                        chunk = self.stream_table.takeSendChunk(stream_id, chunk.data.len - excess) orelse break;
                        if (chunk.data.len == 0 and !chunk.fin) break;
                    }
                    const f = frame.Frame{ .stream = .{ .stream_id = stream_id, .offset = chunk.offset, .data = chunk.data, .fin = chunk.fin } };
                    const need = frame.encodedLen(f) catch continue;
                    if (need > remaining_budget) continue;
                    const encoded_len = frame.encode(out[pos..], f) catch continue;
                    self.stream_table.markSendChunk(stream_id, chunk.data.len, chunk.fin) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => return error.StreamStateError,
                    };
                    pos += encoded_len;
                    built.ack_eliciting = true;
                    built.frames[built.frame_count] = .{ .stream = .{
                        .stream_id = stream_id,
                        .offset = chunk.offset,
                        .len = @intCast(chunk.data.len),
                        .fin = chunk.fin,
                    } };
                    built.frame_count += 1;
                }
            }
        }
        while (built.frame_count < built.frames.len and self.pending_control[index].items.len > 0) {
            const qf = self.pending_control[index].items[0];
            if (std.meta.activeTag(qf) == .datagram) {
                const slot = qf.datagram.slot;
                const payload = if (slot < self.datagrams.items.len) (self.datagrams.items[slot] orelse {
                    _ = self.pending_control[index].orderedRemove(0);
                    continue;
                }) else {
                    _ = self.pending_control[index].orderedRemove(0);
                    continue;
                };
                const len_enc = varint.encodedLen(@intCast(payload.len)) catch break;
                const need = 1 + len_enc + payload.len;
                if (need > out.len - pos) break;
                out[pos] = 0x30;
                pos += 1;
                pos += varint.encode(out[pos..], @intCast(payload.len)) catch break;
                @memcpy(out[pos..][0..payload.len], payload);
                pos += payload.len;
                built.ack_eliciting = true;
                built.frames[built.frame_count] = .{ .datagram = .{ .slot = slot } };
                built.frame_count += 1;
                _ = self.pending_control[index].orderedRemove(0);
                continue;
            }
            const f = self.queuedToFrame(qf) orelse {
                _ = self.pending_control[index].orderedRemove(0);
                continue;
            };
            const need = frame.encodedLen(f) catch break;
            if (need > out.len - pos) break;
            pos += frame.encode(out[pos..], f) catch break;
            if (std.meta.activeTag(f) != .connection_close) built.ack_eliciting = true;
            built.frames[built.frame_count] = .{ .control = qf };
            built.frame_count += 1;
            _ = self.pending_control[index].orderedRemove(0);
        }
        built.len = pos;
        return built;
    }

    fn closeInternal(self: *Connection, now: u64, error_code: u64, frame_type: u64, is_application: bool, reason: []const u8) void {
        if (self.state == .closing or self.state == .draining) return;
        self.state = .closing;
        self.closing_started = now;
        self.now = now;
        self.last_activity = now;
        self.close_error = error_code;
        self.close_frame_type = frame_type;
        self.close_is_application = is_application;
        self.close_reason_len = @min(reason.len, self.close_reason.len);
        @memcpy(self.close_reason[0..self.close_reason_len], reason[0..self.close_reason_len]);
        self.notifyClose();
        self.queueCloseFrame() catch {
            self.control_dropped += 1;
        };
    }

    pub fn close(self: *Connection, now: u64, error_code: u64, reason: []const u8) void {
        self.closeInternal(now, error_code, 0, false, reason);
    }

    pub fn closeApplication(self: *Connection, now: u64, error_code: u64, reason: []const u8) void {
        self.closeInternal(now, error_code, 0, true, reason);
    }

    fn notifyClose(self: *Connection) void {
        if (self.close_notified) return;
        self.close_notified = true;
        if (self.handler.onClose) |f| f(self.handler.ptr, self);
    }

    fn enterDraining(self: *Connection, now: u64) void {
        if (self.state == .draining) return;
        self.state = .draining;
        self.draining_started = now;
        self.now = now;
        self.notifyClose();
    }

    fn queueCloseFrame(self: *Connection) Error!void {
        if (self.close_queued) return;
        var index: usize = 2;
        if (!self.handshake_notified or self.keys[2].tx == null) {
            if (self.keys[1].tx != null) {
                index = 1;
            } else {
                index = 0;
            }
        }
        try self.queueControl(index, .{ .connection_close = .{
            .error_code = self.close_error,
            .frame_type = if (self.close_is_application) null else (self.close_frame_type orelse 0),
            .is_application = self.close_is_application,
        } });
        self.close_queued = true;
    }

    pub fn handleExpiry(self: *Connection, now: u64) Error!void {
        self.now = now;
        if (self.state == .draining) {
            if (self.draining_started) |started| {
                if (now >= satAddDeadline(started, self.close_timeout_ns)) self.expired = true;
            }
            return;
        }
        if (self.state == .closing) {
            if (self.closing_started) |started| {
                if (now >= satAddDeadline(started, self.close_timeout_ns)) {
                    self.state = .draining;
                    self.draining_started = now;
                }
            }
            return;
        }
        if (self.state == .idle) return;
        if (self.idle_timeout_ns > 0) {
            const idle_deadline = satAddDeadline(self.last_activity, self.idle_timeout_ns);
            if (now >= idle_deadline) {
                self.enterDraining(now);
                self.expired = true;
                return;
            }
        }
        if (self.pto_deadline) |deadline| {
            if (now >= deadline) try self.onPtoExpiry(now);
        }
    }

    pub fn nextExpiry(self: *const Connection) ?u64 {
        switch (self.state) {
            .idle => return null,
            .closing => return if (self.closing_started) |s| satAddDeadline(s, self.close_timeout_ns) else null,
            .draining => return if (self.draining_started) |s| satAddDeadline(s, self.close_timeout_ns) else null,
            else => {
                var result: ?u64 = null;
                if (self.idle_timeout_ns > 0) result = satAddDeadline(self.last_activity, self.idle_timeout_ns);
                if (self.pto_deadline) |deadline| {
                    result = if (result) |current| @min(current, deadline) else deadline;
                }
                return result;
            },
        }
    }

    pub fn extendMaxOffset(self: *Connection, amount: u64) Error!void {
        self.stream_table.extendMaxData(amount);
        try self.queueControl(2, .{ .max_data = self.stream_table.max_data });
    }

    pub fn extendMaxStreamOffset(self: *Connection, stream_id: u64, amount: u64) Error!void {
        self.stream_table.extendMaxStreamData(stream_id, amount);
        if (self.stream_table.get(stream_id)) |stream| {
            try self.queueControl(2, .{ .max_stream_data = .{ .stream_id = stream_id, .value = stream.recv_local_limit } });
        }
    }

    pub fn extendMaxStreamsBidi(self: *Connection, amount: u64) Error!void {
        self.stream_table.extendMaxStreamsBidi(amount);
        try self.queueControl(2, .{ .max_streams = .{ .bidi = true, .value = self.stream_table.max_streams_bidi } });
    }

    pub fn extendMaxStreamsUni(self: *Connection, amount: u64) Error!void {
        self.stream_table.extendMaxStreamsUni(amount);
        try self.queueControl(2, .{ .max_streams = .{ .bidi = false, .value = self.stream_table.max_streams_uni } });
    }

    pub fn openUniStream(self: *Connection) Error!u64 {
        return self.stream_table.openLocalUni() catch |err| switch (err) {
            error.StreamLimitError => error.StreamLimitError,
            error.OutOfMemory => error.OutOfMemory,
            else => error.StreamStateError,
        };
    }

    pub fn writevStream(self: *Connection, stream_id: u64, chunks: []const []const u8, fin: bool) Error!streams.WriteResult {
        return self.stream_table.writeStream(stream_id, chunks, fin) catch |err| switch (err) {
            error.StreamStateError => error.StreamStateError,
            error.FlowControlError => error.FlowControlError,
            error.OutOfMemory => error.OutOfMemory,
            error.InvalidStreamId => error.StreamStateError,
            else => error.StreamStateError,
        };
    }

    pub fn sendDatagram(self: *Connection, bytes: []const u8) Error!void {
        if (self.state != .established) return error.InvalidState;
        if (self.peer_max_datagram_frame_size == 0) return error.InvalidState;
        if (bytes.len > self.peer_max_datagram_frame_size) return error.InvalidState;
        if (bytes.len > self.max_datagram_size) return error.InvalidState;
        var slot: usize = self.datagrams.items.len;
        for (self.datagrams.items, 0..) |entry, i| {
            if (entry == null) {
                slot = i;
                break;
            }
        }
        if (slot == self.datagrams.items.len) {
            if (slot >= max_datagram_slots) return error.BufferTooSmall;
            try self.datagrams.append(self.allocator, null);
        }
        const copy = self.allocator.dupe(u8, bytes) catch return error.OutOfMemory;
        self.datagrams.items[slot] = copy;
        self.queueControl(2, .{ .datagram = .{ .slot = slot } }) catch |err| {
            self.allocator.free(copy);
            self.datagrams.items[slot] = null;
            return err;
        };
    }

    fn freeDatagramSlot(self: *Connection, slot: usize) void {
        if (slot >= self.datagrams.items.len) return;
        if (self.datagrams.items[slot]) |data| {
            self.allocator.free(data);
            self.datagrams.items[slot] = null;
        }
    }

    fn deinitDatagrams(self: *Connection) void {
        for (self.datagrams.items) |maybe| {
            if (maybe) |data| self.allocator.free(data);
        }
        self.datagrams.deinit(self.allocator);
    }

    pub fn takeReceivedDatagram(self: *Connection) ?[]const u8 {
        if (!self.rx_datagram_present) return null;
        self.rx_datagram_present = false;
        return self.rx_datagram.items;
    }

    pub fn retryToken(self: *const Connection) []const u8 {
        return self.token[0..self.token_len];
    }

    fn spaceContains(self: *const Connection, index: usize, pn: u64) bool {
        const ranges = self.spaces[index].recv_ranges.items;
        if (ranges.len == 0) return false;
        var lo: usize = 0;
        var hi: usize = ranges.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (ranges[mid].end <= pn) {
                lo = mid + 1;
            } else if (ranges[mid].start > pn) {
                hi = mid;
            } else {
                return true;
            }
        }
        return false;
    }

    fn recordReceivedPn(self: *Connection, index: usize, pn: u64) Error!void {
        try mergeRangeList(self.allocator, &self.spaces[index].recv_ranges, pn, pn + 1);
        while (self.spaces[index].recv_ranges.items.len > max_recv_ranges) {
            _ = self.spaces[index].recv_ranges.orderedRemove(0);
        }
        if (self.spaces[index].largest_recv == null or pn > self.spaces[index].largest_recv.?) {
            self.spaces[index].largest_recv = pn;
        }
    }

    fn processPayload(self: *Connection, space: types.PacketNumberSpace, payload: []const u8, now: u64) Error!void {
        var pos: usize = 0;
        while (pos < payload.len) {
            if (self.state == .draining) return;
            const first = payload[pos];
            if (first == 0x30 or first == 0x31) {
                try self.handleDatagramFrame(space, payload, &pos);
                continue;
            }
            const f = frame.decode(payload, &pos) catch {
                return self.failTransport(.frame_encoding_error, "frame");
            };
            try self.handleFrame(space, f, now);
        }
    }

    fn handleDatagramFrame(self: *Connection, space: types.PacketNumberSpace, payload: []const u8, pos: *usize) Error!void {
        if (space != .application or self.state != .established) return self.failTransport(.protocol_violation, "datagram");
        const kind = payload[pos.*];
        pos.* += 1;
        var data: []const u8 = undefined;
        if (kind == 0x30) {
            const length = varint.decodeAt(payload, pos) catch return self.failTransport(.frame_encoding_error, "datagram");
            const n = std.math.cast(usize, length) orelse return self.failTransport(.frame_encoding_error, "datagram");
            if (n > payload.len - pos.*) return self.failTransport(.frame_encoding_error, "datagram");
            data = payload[pos.* .. pos.* + n];
            pos.* += n;
        } else {
            data = payload[pos.*..];
            pos.* = payload.len;
        }
        self.rx_datagram.clearRetainingCapacity();
        self.rx_datagram.appendSlice(self.allocator, data) catch return error.OutOfMemory;
        self.rx_datagram_present = true;
        self.spaces[2].ack_needed = true;
    }

    fn notifyOpened(self: *Connection, opened: streams.OpenedStreams) void {
        if (self.handler.onStreamOpen) |cb| {
            for (opened.ids[0..opened.len]) |stream_id| cb(self.handler.ptr, self, stream_id);
        }
    }

    fn notifyStreamClose(self: *Connection, stream_id: u64) void {
        if (self.handler.onStreamClose) |cb| cb(self.handler.ptr, self, stream_id);
    }

    fn failCode(self: *Connection, code: u64, reason: []const u8) Error {
        self.closeInternal(self.now, code, 0, false, reason);
        return error.ProtocolError;
    }

    fn failTransport(self: *Connection, code: types.TransportError, reason: []const u8) Error {
        return self.failCode(@backingInt(code), reason);
    }

    fn closeForStreamError(self: *Connection, err: streams.Error) Error {
        return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.FlowControlError => self.failTransport(.flow_control_error, "flow"),
            error.FinalSizeError => self.failTransport(.final_size_error, "final_size"),
            error.StreamLimitError => self.failTransport(.stream_limit_error, "stream_limit"),
            error.StreamStateError, error.InvalidStreamId, error.WouldBlock, error.WriteMore => self.failTransport(.stream_state_error, "stream_state"),
        };
    }

    fn handleCrypto(self: *Connection, space: types.PacketNumberSpace, c: frame.Crypto, now: u64) Error!void {
        const index = @backingInt(space);
        const end = std.math.add(u64, c.offset, @as(u64, @intCast(c.data.len))) catch return self.failTransport(.crypto_buffer_exceeded, "crypto");
        if (end > self.max_crypto_buffer) return self.failTransport(.crypto_buffer_exceeded, "crypto");
        const inserted = self.crypto[index].recv.insert(c.offset, c.data, false) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return self.failTransport(.protocol_violation, "crypto"),
        };
        if (inserted.data.len > 0) {
            const level: types.EncryptionLevel = switch (space) {
                .initial => .initial,
                .handshake => .handshake,
                .application => .application,
            };
            self.tls.feedHandshake(level, inserted.data) catch {
                const alert = self.tls.accepted_alert orelse 0x50;
                return self.failCode(0x100 + @as(u64, alert), "tls_alert");
            };
            try self.checkHandshakeComplete(now);
        }
        self.spaces[index].ack_needed = true;
    }

    fn openPeerStreams(self: *Connection, id: u64) Error!void {
        while (true) {
            const opened = self.stream_table.openPeerUpTo(id) catch |err| return self.closeForStreamError(err);
            self.notifyOpened(opened);
            if (opened.len < streams.max_notify_chunk) break;
        }
    }

    fn frameAllowed(self: *const Connection, space: types.PacketNumberSpace, f: frame.Frame) bool {
        switch (space) {
            .initial, .handshake => return switch (f) {
                .padding, .ping, .ack, .crypto => true,
                .connection_close => |cc| !cc.is_application,
                else => false,
            },
            .application => return switch (f) {
                .stream => self.state == .established,
                .padding, .ping, .ack, .crypto, .new_token, .reset_stream, .stop_sending, .connection_close => true,
                .max_data, .max_stream_data, .max_streams, .data_blocked, .stream_data_blocked, .streams_blocked => true,
                .new_connection_id, .retire_connection_id, .path_challenge, .path_response, .handshake_done => true,
            },
        }
    }

    fn handleFrame(self: *Connection, space: types.PacketNumberSpace, f: frame.Frame, now: u64) Error!void {
        const index = @backingInt(space);
        if (self.state == .closing and std.meta.activeTag(f) != .connection_close) return;
        if (!self.frameAllowed(space, f)) return self.failTransport(.protocol_violation, "frame");
        switch (f) {
            .padding => {},
            .ping => self.spaces[index].ack_needed = true,
            .ack => |ack| try self.handleAck(space, ack),
            .reset_stream => |r| {
                if (self.stream_table.get(r.stream_id) == null) try self.openPeerStreams(r.stream_id);
                if (self.stream_table.get(r.stream_id)) |stream| {
                    var first_reset = false;
                    var recv_credit: u64 = 0;
                    if (stream.local_initiated) {
                        const send_res = self.stream_table.resetLocalStream(r.stream_id, r.error_code) catch |err| return self.closeForStreamError(err);
                        if (send_res.first) first_reset = true;
                    }
                    if (self.stream_table.canReceive(stream)) {
                        const res = self.stream_table.receiveReset(r.stream_id, r.error_code, r.final_size) catch |err| return self.closeForStreamError(err);
                        if (res.first) {
                            first_reset = true;
                            recv_credit += res.credit;
                        }
                    } else if (!stream.local_initiated) {
                        return self.closeForStreamError(error.StreamStateError);
                    }
                    if (first_reset) {
                        if (recv_credit > 0) try self.queueControl(2, .{ .max_data = self.stream_table.max_data });
                        if (self.handler.onStreamReset) |cb| {
                            cb(self.handler.ptr, self, r.stream_id, r.error_code);
                        } else {
                            self.handler.onStream(self.handler.ptr, self, .{ .reset = .{ .stream_id = r.stream_id, .error_code = r.error_code } });
                        }
                        if (self.stream_table.retireIfClosed(r.stream_id)) self.notifyStreamClose(r.stream_id);
                    }
                }
                self.spaces[index].ack_needed = true;
            },
            .stop_sending => |s| {
                if (self.stream_table.get(s.stream_id)) |_| {
                    const res = self.stream_table.receiveStopSending(s.stream_id, s.error_code) catch |err| return self.closeForStreamError(err);
                    if (res.first) {
                        try self.queueControl(2, .{ .reset_stream = .{
                            .stream_id = s.stream_id,
                            .error_code = res.error_code,
                            .final_size = res.final_size,
                        } });
                        if (self.handler.onStopSending) |cb| cb(self.handler.ptr, self, s.stream_id, s.error_code);
                    }
                }
                self.spaces[index].ack_needed = true;
            },
            .crypto => |c| try self.handleCrypto(space, c, now),
            .new_token => self.spaces[index].ack_needed = true,
            .stream => |s| {
                if (self.stream_table.get(s.stream_id) == null) try self.openPeerStreams(s.stream_id);
                if (self.stream_table.get(s.stream_id) != null) {
                    const out = self.stream_table.receiveStream(s.stream_id, s.offset, s.data, s.fin) catch |err| return self.closeForStreamError(err);
                    if (out.data.len > 0 or out.fin) {
                        self.handler.onStream(self.handler.ptr, self, .{ .data = .{
                            .stream_id = s.stream_id,
                            .bytes = out.data,
                            .fin = out.fin,
                        } });
                        if (self.stream_table.retireIfClosed(s.stream_id)) self.notifyStreamClose(s.stream_id);
                    }
                }
                self.spaces[index].ack_needed = true;
            },
            .max_data => |v| {
                self.stream_table.applyMaxData(v) catch |err| return self.closeForStreamError(err);
                self.spaces[index].ack_needed = true;
            },
            .max_stream_data => |m| {
                if (self.stream_table.get(m.stream_id) != null) {
                    self.stream_table.applyMaxStreamData(m.stream_id, m.max_stream_data) catch |err| return self.closeForStreamError(err);
                }
                self.spaces[index].ack_needed = true;
            },
            .max_streams => |m| {
                self.stream_table.applyMaxStreams(m.bidi, m.max_streams) catch |err| return self.closeForStreamError(err);
                self.spaces[index].ack_needed = true;
            },
            .data_blocked => self.spaces[index].ack_needed = true,
            .stream_data_blocked => self.spaces[index].ack_needed = true,
            .streams_blocked => self.spaces[index].ack_needed = true,
            .new_connection_id => self.spaces[index].ack_needed = true,
            .retire_connection_id => self.spaces[index].ack_needed = true,
            .path_challenge => |data| {
                try self.queueControl(2, .{ .path_response = data });
                self.spaces[index].ack_needed = true;
            },
            .path_response => self.spaces[index].ack_needed = true,
            .connection_close => |cc| {
                self.close_error = cc.error_code;
                self.close_frame_type = cc.frame_type;
                self.close_is_application = cc.is_application;
                self.close_reason_len = @min(cc.reason.len, self.close_reason.len);
                @memcpy(self.close_reason[0..self.close_reason_len], cc.reason[0..self.close_reason_len]);
                self.enterDraining(now);
            },
            .handshake_done => self.spaces[index].ack_needed = true,
        }
    }

    fn removeSent(self: *Connection, index: usize, at: usize) void {
        _ = self.spaces[index].sent.orderedRemove(at);
    }

    fn requeueSentPacket(self: *Connection, index: usize, pkt: SentPacket) Error!bool {
        var any = false;
        for (pkt.frames[0..pkt.frame_count]) |sf| {
            switch (sf) {
                .crypto => |cr| {
                    try self.crypto[index].pending_ranges.append(self.allocator, .{ .start = cr.offset, .end = cr.offset + cr.len });
                    any = true;
                },
                .stream => |sr| {
                    try self.pending_stream.append(self.allocator, .{
                        .stream_id = sr.stream_id,
                        .offset = sr.offset,
                        .len = sr.len,
                        .fin = sr.fin,
                    });
                    any = true;
                },
                .datagram => |d| {
                    try self.queueControl(index, .{ .datagram = .{ .slot = d.slot } });
                    any = true;
                },
                .control => |c| switch (c) {
                    .datagram, .ping => {},
                    .max_data => |value| {
                        if (value >= self.stream_table.max_data) {
                            try self.queueControl(index, c);
                            any = true;
                        }
                    },
                    .max_stream_data => |m| {
                        const stream = self.stream_table.get(m.stream_id) orelse continue;
                        if (m.value >= stream.recv_local_limit) {
                            try self.queueControl(index, c);
                            any = true;
                        }
                    },
                    .max_streams => |m| {
                        const current = if (m.bidi) self.stream_table.max_streams_bidi else self.stream_table.max_streams_uni;
                        if (m.value >= current) {
                            try self.queueControl(index, c);
                            any = true;
                        }
                    },
                    else => {
                        try self.queueControl(index, c);
                        any = true;
                    },
                },
            }
        }
        return any;
    }

    fn ackSentPacket(self: *Connection, index: usize, pkt: SentPacket) void {
        _ = index;
        for (pkt.frames[0..pkt.frame_count]) |sf| {
            switch (sf) {
                .stream => |sr| {
                    var closed = false;
                    if (self.stream_table.ackStream(sr.stream_id, sr.offset, @as(usize, @intCast(sr.len)), sr.fin)) |outcome| {
                        closed = outcome.closed;
                    } else |_| {}
                    if (self.handler.onAck) |cb| cb(self.handler.ptr, self, sr.stream_id, sr.len);
                    if (closed) self.notifyStreamClose(sr.stream_id);
                },
                .crypto => {},
                .datagram => |d| self.freeDatagramSlot(d.slot),
                .control => |c| switch (c) {
                    .reset_stream => |r| {
                        if (self.stream_table.get(r.stream_id)) |stream| {
                            stream.reset_acked = true;
                            if (self.stream_table.retireIfClosed(r.stream_id)) self.notifyStreamClose(r.stream_id);
                        }
                    },
                    else => {},
                },
            }
        }
    }

    fn refreshPto(self: *Connection) void {
        var any = false;
        for (0..3) |i| {
            if (self.spaces[i].sent.items.len > 0) any = true;
        }
        self.pto_count = 0;
        self.pto_deadline = if (any) (std.math.add(u64, self.now, self.pto_ns) catch types.max_varint) else null;
    }

    fn handleAck(self: *Connection, space: types.PacketNumberSpace, ack: frame.AckFrame) Error!void {
        const index = @backingInt(space);
        var iterator = ack.iterator() catch return self.failTransport(.frame_encoding_error, "ack");
        var ranges: [32]frame.AckRange = undefined;
        ranges[0] = ack.firstRange() catch return self.failTransport(.frame_encoding_error, "ack");
        var range_count: usize = 1;
        while (true) {
            const maybe = iterator.next() catch return self.failTransport(.frame_encoding_error, "ack");
            const range = maybe orelse break;
            if (range_count < ranges.len) {
                ranges[range_count] = range;
                range_count += 1;
            }
        }
        if (ack.largest_ack >= self.spaces[index].next_pn and self.spaces[index].next_pn > 0) {
            return self.failTransport(.protocol_violation, "ack_future");
        }
        var i: usize = 0;
        while (i < self.spaces[index].sent.items.len) {
            const pkt = self.spaces[index].sent.items[i];
            var acked = false;
            if (pkt.pn <= ack.largest_ack) {
                for (ranges[0..range_count]) |range| {
                    if (pkt.pn >= range.smallest and pkt.pn <= range.largest) {
                        acked = true;
                        break;
                    }
                }
            }
            if (acked) {
                self.removeSent(index, i);
                self.ackSentPacket(index, pkt);
            } else if (ack.largest_ack >= pkt.pn and ack.largest_ack - pkt.pn >= 3) {
                self.removeSent(index, i);
                _ = try self.requeueSentPacket(index, pkt);
            } else {
                i += 1;
            }
        }
        if (self.spaces[index].largest_acked == null or ack.largest_ack > self.spaces[index].largest_acked.?) {
            self.spaces[index].largest_acked = ack.largest_ack;
        }
        self.refreshPto();
    }

    fn onPtoExpiry(self: *Connection, now: u64) Error!void {
        var any = false;
        for (0..3) |index| {
            for (self.spaces[index].sent.items) |pkt| {
                if (try self.requeueSentPacket(index, pkt)) any = true;
            }
            self.spaces[index].sent.clearRetainingCapacity();
        }
        self.pto_count +|= 1;
        const shift: u6 = @intCast(@min(self.pto_count, 4));
        const factor = @as(u64, 1) << shift;
        const delay = std.math.mul(u64, self.pto_ns, factor) catch types.max_varint;
        self.pto_deadline = if (any) satAddDeadline(now, delay) else null;
    }

    fn hostCryptoData(ptr: *anyopaque, level: types.EncryptionLevel, data: []const u8) bool {
        const self: *Connection = @ptrCast(@alignCast(ptr));
        return self.onCryptoData(level, data);
    }

    fn hostSecret(ptr: *anyopaque, level: types.EncryptionLevel, rx: ?[]const u8, tx: ?[]const u8) bool {
        const self: *Connection = @ptrCast(@alignCast(ptr));
        return self.onSecret(level, rx, tx);
    }

    fn hostRemoteParams(ptr: *anyopaque, params: []const u8) bool {
        const self: *Connection = @ptrCast(@alignCast(ptr));
        self.installRemoteParams(params) catch return false;
        return true;
    }

    fn hostAlert(ptr: *anyopaque, alert: u8) void {
        const self: *Connection = @ptrCast(@alignCast(ptr));
        self.tls_alert = alert;
    }

    fn mapCipher(cipher: tls.Cipher) ?crypto.CipherSuite {
        return switch (cipher) {
            .aes_128_gcm => .aes_128_gcm_sha256,
            .aes_256_gcm => .aes_256_gcm_sha384,
            .chacha20_poly1305 => .chacha20_poly1305_sha256,
            .unsupported => null,
        };
    }

    fn onSecret(self: *Connection, level: types.EncryptionLevel, rx: ?[]const u8, tx: ?[]const u8) bool {
        if (level == .initial) return true;
        const suite = mapCipher(self.tls.cipher()) orelse return false;
        self.installSecret(level, rx, tx, suite) catch return false;
        return true;
    }

    fn onCryptoData(self: *Connection, level: types.EncryptionLevel, data: []const u8) bool {
        if (self.state == .closing or self.state == .draining) return true;
        const index = @backingInt(level);
        const cs = &self.crypto[index];
        if (data.len > self.max_crypto_buffer) return false;
        if (cs.send.items.len > self.max_crypto_buffer - data.len) return false;
        cs.send.appendSlice(self.allocator, data) catch return false;
        return true;
    }

    fn installSecret(self: *Connection, level: types.EncryptionLevel, rx: ?[]const u8, tx: ?[]const u8, suite: crypto.CipherSuite) Error!void {
        const index = @backingInt(level);
        if (rx) |secret| {
            if (secret.len != crypto.secretLen(suite)) return error.CryptoError;
            const derived = crypto.derivePacketKeys(secret, suite) catch return error.CryptoError;
            if (level == .application and self.keys[index].rx != null) {
                self.keys[index].prev_rx = self.keys[index].rx;
                const grace = std.math.mul(u64, self.pto_ns, 3) catch types.max_varint;
                self.keys[index].prev_rx_until = satAddDeadline(self.now, grace);
            }
            self.keys[index].rx = derived;
        }
        if (tx) |secret| {
            if (secret.len != crypto.secretLen(suite)) return error.CryptoError;
            self.keys[index].tx = crypto.derivePacketKeys(secret, suite) catch return error.CryptoError;
        }
        if (level == .handshake and (self.state == .idle or self.state == .initial)) self.state = .handshake;
    }

    fn checkHandshakeComplete(self: *Connection, now: u64) Error!void {
        if (self.handshake_notified) return;
        if (self.state != .initial and self.state != .handshake and self.state != .idle) return;
        if (!self.tls.isComplete()) return;
        self.state = .established;
        self.handshake_notified = true;
        self.now = now;
        try self.queueControl(2, .handshake_done);
        if (self.handler.onHandshake) |f| f(self.handler.ptr, self);
    }

    fn installRemoteParams(self: *Connection, bytes: []const u8) Error!void {
        const params = try TransportParams.decode(bytes);
        if (params.initial_scid) |cid| {
            if (!cid.eql(&self.remote_cid)) return error.TransportParameterError;
        }
        if (params.original_dcid) |cid| {
            if (self.is_server and self.original_dcid.len > 0 and !cid.eql(&self.original_dcid)) return error.TransportParameterError;
        }
        self.stream_table.applyRemoteTransport(
            params.initial_max_data,
            params.initial_max_streams_bidi,
            params.initial_max_streams_uni,
            params.initial_max_stream_data_bidi_local,
            params.initial_max_stream_data_bidi_remote,
            params.initial_max_stream_data_uni,
        );
        if (params.max_idle_timeout_ms > 0) {
            const remote_ns = std.math.mul(u64, params.max_idle_timeout_ms, std.time.ns_per_ms) catch types.max_varint;
            if (self.idle_timeout_ns == 0) {
                self.idle_timeout_ns = remote_ns;
            } else {
                self.idle_timeout_ns = @min(self.idle_timeout_ns, remote_ns);
            }
        }
        self.peer_max_datagram_frame_size = params.max_datagram_frame_size;
        self.remote_params = params;
    }

    fn queueControl(self: *Connection, index: usize, qf: QueuedFrame) Error!void {
        const items = self.pending_control[index].items;
        switch (qf) {
            .max_data => |value| {
                for (items) |*item| {
                    if (item.* == .max_data) {
                        item.* = .{ .max_data = @max(item.max_data, value) };
                        return;
                    }
                }
            },
            .max_stream_data => |m| {
                for (items) |*item| {
                    if (item.* == .max_stream_data and item.max_stream_data.stream_id == m.stream_id) {
                        item.* = .{ .max_stream_data = .{ .stream_id = m.stream_id, .value = @max(item.max_stream_data.value, m.value) } };
                        return;
                    }
                }
            },
            .max_streams => |m| {
                for (items) |*item| {
                    if (item.* == .max_streams and item.max_streams.bidi == m.bidi) {
                        item.* = .{ .max_streams = .{ .bidi = m.bidi, .value = @max(item.max_streams.value, m.value) } };
                        return;
                    }
                }
            },
            else => {},
        }
        self.pending_control[index].append(self.allocator, qf) catch return error.OutOfMemory;
    }
};

test {
    _ = @import("recovery.zig");
}

fn makeCid(text: []const u8) types.ConnectionId {
    var cid = types.ConnectionId{};
    @memcpy(cid.bytes[0..text.len], text);
    cid.len = @intCast(text.len);
    return cid;
}

const test_cert_pem =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBdDCCARqgAwIBAgIUZoVWbX5A6TJE0Qj6v9p3t9oMh6UwCgYIKoZIzj0EAwIw
    \\FDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTEwNTA2MTUyN1oYDzIxMjYxMDEy
    \\MDYxNTI3WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjO
    \\PQMBBwNCAATYLW2sIVYpiJV0MJBsKQQeKj0+53kAd3JBDq2frJams04Ch4C/ttzK
    \\XG4BTO698PO8cpGjiSisYjt4egv2hDCgo0gwRjAdBgNVHQ4EFgQU1qMFPNurMxyP
    \\DuZ4L6yk0MfthpEwDwYDVR0TAQH/BAUwAwEB/zAUBgNVHREEDTALgglsb2NhbGhv
    \\c3QwCgYIKoZIzj0EAwIDSAAwRQIhANbY8v4TpBDq/M/yTstfqsBLt3vpZeqdBqy/
    \\RY2oSoywAiAeMlwB26farGWvXWCJZMbahVb7jhTJc3QO18HCWQ5ewQ==
    \\-----END CERTIFICATE-----
    \\
;

const test_key_pem =
    \\-----BEGIN PRIVATE KEY-----
    \\MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQglmwDeGezcGGtSzLo
    \\hPuxxG5caYK0IWPTobG8KtdYvxqhRANCAATYLW2sIVYpiJV0MJBsKQQeKj0+53kA
    \\d3JBDq2frJams04Ch4C/ttzKXG4BTO698PO8cpGjiSisYjt4egv2hDCg
    \\-----END PRIVATE KEY-----
    \\
;

const Recorder = struct {
    handshakes: usize = 0,
    opens: [128]u64 = undefined,
    open_count: usize = 0,
    closes: [32]u64 = undefined,
    close_count: usize = 0,
    stream_resets: [16]struct { id: u64, code: u64 } = undefined,
    stream_reset_count: usize = 0,
    reset_events: usize = 0,
    last_reset_stream: u64 = 0,
    acks: [16]struct { id: u64, len: u64 } = undefined,
    ack_count: usize = 0,
    stops: [16]struct { id: u64, code: u64 } = undefined,
    stop_count: usize = 0,
    on_closes: usize = 0,
    flushes: usize = 0,
    stream_data_count: usize = 0,
    last_stream_id: u64 = 0,
    last_data: [2048]u8 = undefined,
    last_data_len: usize = 0,
    last_fin: bool = false,
    flush_answer_stream: ?u64 = null,
    flush_answer_bytes: []const u8 = &.{},

    fn handler(self: *Recorder) Handler {
        return .{
            .ptr = @ptrCast(self),
            .onStream = &Recorder.onStream,
            .onHandshake = &Recorder.onHandshake,
            .onStreamOpen = &Recorder.onStreamOpen,
            .onStreamClose = &Recorder.onStreamClose,
            .onStreamReset = &Recorder.onStreamReset,
            .onAck = &Recorder.onAck,
            .onStopSending = &Recorder.onStopSending,
            .onClose = &Recorder.onClose,
            .flush = &Recorder.flush,
        };
    }

    fn handlerWithoutReset(self: *Recorder) Handler {
        var h = self.handler();
        h.onStreamReset = null;
        return h;
    }

    fn onStream(ptr: *anyopaque, conn: *Connection, event: StreamEvent) void {
        _ = conn;
        const self: *Recorder = @ptrCast(@alignCast(ptr));
        switch (event) {
            .data => |d| {
                self.stream_data_count += 1;
                self.last_stream_id = d.stream_id;
                const n = @min(d.bytes.len, self.last_data.len);
                @memcpy(self.last_data[0..n], d.bytes[0..n]);
                self.last_data_len = d.bytes.len;
                self.last_fin = d.fin;
            },
            .reset => |r| {
                self.reset_events += 1;
                self.last_reset_stream = r.stream_id;
            },
        }
    }

    fn onHandshake(ptr: *anyopaque, conn: *Connection) void {
        _ = conn;
        const self: *Recorder = @ptrCast(@alignCast(ptr));
        self.handshakes += 1;
    }

    fn onStreamOpen(ptr: *anyopaque, conn: *Connection, stream_id: u64) void {
        _ = conn;
        const self: *Recorder = @ptrCast(@alignCast(ptr));
        const index = self.open_count;
        self.open_count += 1;
        if (index < self.opens.len) self.opens[index] = stream_id;
    }

    fn onStreamClose(ptr: *anyopaque, conn: *Connection, stream_id: u64) void {
        _ = conn;
        const self: *Recorder = @ptrCast(@alignCast(ptr));
        if (self.close_count < self.closes.len) {
            self.closes[self.close_count] = stream_id;
            self.close_count += 1;
        }
    }

    fn onStreamReset(ptr: *anyopaque, conn: *Connection, stream_id: u64, code: u64) void {
        _ = conn;
        const self: *Recorder = @ptrCast(@alignCast(ptr));
        if (self.stream_reset_count < self.stream_resets.len) {
            self.stream_resets[self.stream_reset_count] = .{ .id = stream_id, .code = code };
            self.stream_reset_count += 1;
        }
    }

    fn onAck(ptr: *anyopaque, conn: *Connection, stream_id: u64, acked_len: u64) void {
        _ = conn;
        const self: *Recorder = @ptrCast(@alignCast(ptr));
        if (self.ack_count < self.acks.len) {
            self.acks[self.ack_count] = .{ .id = stream_id, .len = acked_len };
            self.ack_count += 1;
        }
    }

    fn onStopSending(ptr: *anyopaque, conn: *Connection, stream_id: u64, code: u64) void {
        _ = conn;
        const self: *Recorder = @ptrCast(@alignCast(ptr));
        if (self.stop_count < self.stops.len) {
            self.stops[self.stop_count] = .{ .id = stream_id, .code = code };
            self.stop_count += 1;
        }
    }

    fn onClose(ptr: *anyopaque, conn: *Connection) void {
        _ = conn;
        const self: *Recorder = @ptrCast(@alignCast(ptr));
        self.on_closes += 1;
    }

    fn flush(ptr: *anyopaque, conn: *Connection, now: u64) void {
        _ = now;
        const self: *Recorder = @ptrCast(@alignCast(ptr));
        self.flushes += 1;
        if (self.flush_answer_stream) |stream_id| {
            conn.pending.answer(stream_id, self.flush_answer_bytes, 0x2);
            self.flush_answer_stream = null;
        }
    }
};

const TestEnv = struct {
    tmp: std.testing.TmpDir,
    creds: tls.ServerCredentials,
    rec: Recorder = .{},

    fn init() !TestEnv {
        var tmp = std.testing.tmpDir(.{});
        errdefer tmp.cleanup();
        const io = std.Io.Threaded.global_single_threaded.io();
        try tmp.dir.writeFile(io, .{ .sub_path = "cert.pem", .data = test_cert_pem });
        try tmp.dir.writeFile(io, .{ .sub_path = "key.pem", .data = test_key_pem });
        var cert_buf: [std.fs.max_path_bytes]u8 = undefined;
        var key_buf: [std.fs.max_path_bytes]u8 = undefined;
        const cert_len = try tmp.dir.realPathFile(io, "cert.pem", &cert_buf);
        const key_len = try tmp.dir.realPathFile(io, "key.pem", &key_buf);
        const creds = try tls.ServerCredentials.load(cert_buf[0..cert_len], key_buf[0..key_len]);
        return .{ .tmp = tmp, .creds = creds };
    }

    fn deinit(self: *TestEnv) void {
        self.creds.deinit();
        self.tmp.cleanup();
    }

    fn config(self: *TestEnv, local_cid: []const u8, remote_cid: []const u8, original_dcid: []const u8) Config {
        return .{
            .creds = &self.creds,
            .handler = self.rec.handler(),
            .local_cid = makeCid(local_cid),
            .remote_cid = makeCid(remote_cid),
            .original_dcid = makeCid(original_dcid),
        };
    }
};

const TestPacket = struct {
    pn: u64,
    payload_len: usize,
    consumed: usize,
};

fn encodeTestFrames(out: []u8, frames: []const frame.Frame) !usize {
    var pos: usize = 0;
    for (frames) |f| pos += try frame.encode(out[pos..], f);
    return pos;
}

fn buildClientPacket(conn: *Connection, space: types.PacketNumberSpace, pn: u64, payload: []const u8, out: []u8) !usize {
    return buildClientPacketEx(conn, space, pn, payload, null, null, out);
}

fn buildClientPacketToken(conn: *Connection, space: types.PacketNumberSpace, pn: u64, payload: []const u8, token: []const u8, out: []u8) !usize {
    return buildClientPacketEx(conn, space, pn, payload, token, null, out);
}

fn buildClientPacketWithKeys(conn: *Connection, space: types.PacketNumberSpace, pn: u64, payload: []const u8, keys: *const crypto.PacketKeys, out: []u8) !usize {
    return buildClientPacketEx(conn, space, pn, payload, null, keys, out);
}

fn buildClientPacketEx(
    conn: *Connection,
    space: types.PacketNumberSpace,
    pn: u64,
    payload: []const u8,
    token: ?[]const u8,
    key_override: ?*const crypto.PacketKeys,
    out: []u8,
) !usize {
    const keys = key_override orelse &conn.keys[@backingInt(space)].rx.?;
    const pn_len: usize = 4;
    const long = space != .application;
    var h: usize = 0;
    if (long) {
        out[0] = (if (space == .initial) @as(u8, 0xc0) else @as(u8, 0xe0)) | @as(u8, @intCast(pn_len - 1));
        h = 1;
        std.mem.writeInt(u32, out[h..][0..4], types.Version.v1, .big);
        h += 4;
        out[h] = @intCast(conn.local_cid.len);
        h += 1;
        @memcpy(out[h..][0..conn.local_cid.len], conn.local_cid.slice());
        h += conn.local_cid.len;
        out[h] = @intCast(conn.remote_cid.len);
        h += 1;
        @memcpy(out[h..][0..conn.remote_cid.len], conn.remote_cid.slice());
        h += conn.remote_cid.len;
        if (space == .initial) {
            const tok = token orelse &.{};
            h += try varint.encode(out[h..], tok.len);
            @memcpy(out[h..][0..tok.len], tok);
            h += tok.len;
        }
        const length = pn_len + payload.len + 16;
        h += try varint.encode(out[h..], length);
    } else {
        out[0] = 0x40 | @as(u8, @intCast(pn_len - 1));
        h = 1;
        @memcpy(out[h..][0..conn.local_cid.len], conn.local_cid.slice());
        h += conn.local_cid.len;
    }
    const pn_offset = h;
    std.mem.writeInt(u32, out[h..][0..4], @truncate(pn), .big);
    h += pn_len;
    const tagged_len = try crypto.encryptPayload(keys, pn, out[0..h], payload, out[h..]);
    const total = h + tagged_len;
    const sample: [16]u8 = out[pn_offset + 4 ..][0..16].*;
    const mask = try crypto.headerProtectionMask(keys, &sample);
    out[0] ^= mask[0] & (if (long) @as(u8, 0x0f) else @as(u8, 0x1f));
    for (0..pn_len) |i| out[pn_offset + i] ^= mask[1 + i];
    return total;
}

fn openServerPacket(conn: *Connection, space: types.PacketNumberSpace, packet: []const u8, out_payload: []u8) !TestPacket {
    const keys = conn.keys[@backingInt(space)].tx.?;
    const long = space != .application;
    var p: usize = 1;
    var pn_offset: usize = 0;
    var end: usize = packet.len;
    var mask_offset: usize = 0;
    if (long) {
        p += 4;
        const dcid_len = packet[p];
        p += 1 + dcid_len;
        const scid_len = packet[p];
        p += 1 + scid_len;
        if (space == .initial) {
            const token_len = try varint.decodeAt(packet, &p);
            p += @intCast(token_len);
        }
        const length = try varint.decodeAt(packet, &p);
        pn_offset = p;
        end = p + @as(usize, @intCast(length));
        mask_offset = pn_offset;
    } else {
        pn_offset = 1 + conn.remote_cid.len;
        end = packet.len;
        mask_offset = pn_offset;
    }
    const sample: [16]u8 = packet[mask_offset + 4 ..][0..16].*;
    const mask = try crypto.headerProtectionMask(&keys, &sample);
    const masked_first = packet[0] ^ (mask[0] & (if (long) @as(u8, 0x0f) else @as(u8, 0x1f)));
    const pn_len: usize = @as(usize, masked_first & 0x03) + 1;
    var header: [128]u8 = undefined;
    @memcpy(header[0..pn_offset], packet[0..pn_offset]);
    header[0] = masked_first;
    var pn: u64 = 0;
    for (0..pn_len) |i| {
        const b = packet[pn_offset + i] ^ mask[1 + i];
        header[pn_offset + i] = b;
        pn = (pn << 8) | b;
    }
    const dec_len = try crypto.decryptPayload(&keys, pn, header[0 .. pn_offset + pn_len], packet[pn_offset + pn_len .. end], out_payload);
    return .{ .pn = pn, .payload_len = dec_len, .consumed = if (long) end else packet.len };
}

fn makeEstablished(env: *TestEnv, cfg_in: Config) !*Connection {
    var cfg = cfg_in;
    cfg.creds = &env.creds;
    const conn = try Connection.init(std.testing.allocator, cfg);
    errdefer conn.deinit();
    const rx_secret: [32]u8 = @splat(0x21);
    const tx_secret: [32]u8 = @splat(0x22);
    try conn.installSecret(.handshake, &rx_secret, &tx_secret, .aes_128_gcm_sha256);
    try conn.installSecret(.application, &rx_secret, &tx_secret, .aes_128_gcm_sha256);
    conn.tls.handshake_complete = true;
    try conn.checkHandshakeComplete(0);
    conn.pending_control[2].clearRetainingCapacity();
    conn.spaces[2].ack_needed = false;
    return conn;
}

test "connection fsm transitions idle initial handshake established closing draining" {
    var env = try TestEnv.init();
    defer env.deinit();
    var cfg = env.config("server00", "client00", "origcid0");
    cfg.idle_timeout_ns = 10 * std.time.ns_per_s;
    cfg.close_timeout_ns = 3 * std.time.ns_per_s;
    const conn = try Connection.init(std.testing.allocator, cfg);
    defer conn.deinit();
    try std.testing.expectEqual(State.idle, conn.state);
    var payload_buf: [64]u8 = undefined;
    const payload_len = try encodeTestFrames(&payload_buf, &.{.{ .ping = {} }});
    var pkt: [256]u8 = undefined;
    const pkt_len = try buildClientPacket(conn, .initial, 0, payload_buf[0..payload_len], &pkt);
    try conn.receive(pkt[0..pkt_len], 50);
    try std.testing.expectEqual(State.initial, conn.state);
    const secret: [32]u8 = @splat(0x31);
    try conn.installSecret(.handshake, &secret, &secret, .aes_128_gcm_sha256);
    try std.testing.expectEqual(State.handshake, conn.state);
    conn.tls.handshake_complete = true;
    try conn.checkHandshakeComplete(100);
    try std.testing.expectEqual(State.established, conn.state);
    try std.testing.expectEqual(@as(usize, 1), env.rec.handshakes);
    conn.close(200, 0x1, "bye");
    try std.testing.expectEqual(State.closing, conn.state);
    try std.testing.expectEqual(@as(usize, 1), env.rec.on_closes);
    try std.testing.expectEqual(@as(u64, 0x1), conn.close_error);
    const close_deadline = conn.closing_started.? + conn.close_timeout_ns;
    try conn.handleExpiry(close_deadline + 1);
    try std.testing.expectEqual(State.draining, conn.state);
    try std.testing.expectEqual(@as(usize, 1), env.rec.on_closes);
    try conn.handleExpiry(conn.draining_started.? + conn.close_timeout_ns + 1);
    try std.testing.expect(conn.expired);
}

test "packet number reconstruction and per space crypto" {
    try std.testing.expectEqual(@as(u64, 0), decodePacketNumber(null, 0, 1));
    try std.testing.expectEqual(@as(u64, 0xa82f9b32), decodePacketNumber(0xa82f30ea, 0x9b32, 2));
    try std.testing.expectEqual(@as(u64, 0x0040), decodePacketNumber(0x003f, 0x40, 1));
    try std.testing.expectEqual(@as(u64, 0x00ff), decodePacketNumber(0x0100, 0xff, 1));
    try std.testing.expectEqual(@as(u64, 0x0100), decodePacketNumber(0x00ff, 0x00, 1));
    var env = try TestEnv.init();
    defer env.deinit();
    const conn = try Connection.init(std.testing.allocator, env.config("server00", "client00", "origcid0"));
    defer conn.deinit();
    var payload_buf: [128]u8 = undefined;
    const payload_len = try encodeTestFrames(&payload_buf, &.{.{ .ping = {} }});
    var pkt: [256]u8 = undefined;
    const pkt_len = try buildClientPacket(conn, .initial, 0, payload_buf[0..payload_len], &pkt);
    try conn.receive(pkt[0..pkt_len], 100);
    try std.testing.expectEqual(@as(?u64, 0), conn.spaces[0].largest_recv);
    try std.testing.expect(conn.spaces[0].ack_needed);
    var out: [1500]u8 = undefined;
    const written = (try conn.flush(&out, 101)).?;
    try std.testing.expect(written >= 1200);
    var plain: [1500]u8 = undefined;
    const opened = try openServerPacket(conn, .initial, out[0..written], &plain);
    try std.testing.expectEqual(@as(u64, 0), opened.pn);
    try std.testing.expectEqual(written, opened.consumed);
    var pos: usize = 0;
    var saw_ack = false;
    while (pos < opened.payload_len) {
        const f = try frame.decode(plain[0..opened.payload_len], &pos);
        switch (f) {
            .ack => |a| {
                saw_ack = true;
                try std.testing.expectEqual(@as(u64, 0), a.largest_ack);
            },
            else => {},
        }
    }
    try std.testing.expect(saw_ack);
    const cfg2 = env.config("server00", "client00", "origcid0");
    const conn2 = try makeEstablished(&env, cfg2);
    defer conn2.deinit();
    const hs_len = try buildClientPacket(conn2, .handshake, 0, payload_buf[0..payload_len], &pkt);
    try conn2.receive(pkt[0..hs_len], 200);
    try std.testing.expectEqual(@as(?u64, 0), conn2.spaces[1].largest_recv);
    const app_len = try buildClientPacket(conn2, .application, 5, payload_buf[0..payload_len], &pkt);
    try conn2.receive(pkt[0..app_len], 201);
    try std.testing.expectEqual(@as(?u64, 5), conn2.spaces[2].largest_recv);
    const out_len = (try conn2.flush(&out, 202)).?;
    const hs_open = try openServerPacket(conn2, .handshake, out[0..out_len], &plain);
    try std.testing.expect(hs_open.consumed < out_len);
    const app_open = try openServerPacket(conn2, .application, out[hs_open.consumed..out_len], &plain);
    try std.testing.expectEqual(@as(u64, 0), app_open.pn);
}

test "crypto stream queues reassemble out of order" {
    var env = try TestEnv.init();
    defer env.deinit();
    const conn = try Connection.init(std.testing.allocator, env.config("server00", "client00", "origcid0"));
    defer conn.deinit();
    var payload_buf: [128]u8 = undefined;
    var pkt: [256]u8 = undefined;
    var pn: u64 = 0;
    var plen = try encodeTestFrames(&payload_buf, &.{.{ .crypto = .{ .offset = 8, .data = "ZZ" } }});
    var n = try buildClientPacket(conn, .initial, pn, payload_buf[0..plen], &pkt);
    pn += 1;
    try conn.receive(pkt[0..n], 10);
    try std.testing.expectEqual(@as(u64, 10), conn.crypto[0].recv.highest);
    try std.testing.expectEqual(@as(u64, 0), conn.crypto[0].recv.contiguous);
    const header = [_]u8{ 0x01, 0x00, 0x00, 0x20 };
    plen = try encodeTestFrames(&payload_buf, &.{.{ .crypto = .{ .offset = 0, .data = &header } }});
    n = try buildClientPacket(conn, .initial, pn, payload_buf[0..plen], &pkt);
    pn += 1;
    try conn.receive(pkt[0..n], 20);
    try std.testing.expectEqual(@as(u64, 4), conn.crypto[0].recv.contiguous);
    plen = try encodeTestFrames(&payload_buf, &.{.{ .crypto = .{ .offset = 4, .data = "ABCD" } }});
    n = try buildClientPacket(conn, .initial, pn, payload_buf[0..plen], &pkt);
    pn += 1;
    try conn.receive(pkt[0..n], 30);
    try std.testing.expectEqual(@as(u64, 10), conn.crypto[0].recv.contiguous);
    plen = try encodeTestFrames(&payload_buf, &.{.{ .crypto = .{ .offset = 0, .data = &header } }});
    n = try buildClientPacket(conn, .initial, pn, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 40);
    try std.testing.expectEqual(@as(u64, 10), conn.crypto[0].recv.contiguous);
    try std.testing.expectEqual(State.initial, conn.state);
}

test "frame dispatch streams reassembly callbacks and flow control" {
    var env = try TestEnv.init();
    defer env.deinit();
    const conn = try makeEstablished(&env, env.config("server00", "client00", "origcid0"));
    defer conn.deinit();
    var payload_buf: [256]u8 = undefined;
    var pkt: [512]u8 = undefined;
    var plen = try encodeTestFrames(&payload_buf, &.{.{ .stream = .{ .stream_id = 0, .offset = 5, .data = "fghij", .fin = false } }});
    var n = try buildClientPacket(conn, .application, 0, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 10);
    try std.testing.expectEqual(@as(usize, 1), env.rec.open_count);
    try std.testing.expectEqual(@as(u64, 0), env.rec.opens[0]);
    try std.testing.expectEqual(@as(usize, 0), env.rec.stream_data_count);
    plen = try encodeTestFrames(&payload_buf, &.{.{ .stream = .{ .stream_id = 0, .offset = 0, .data = "abcde", .fin = true } }});
    n = try buildClientPacket(conn, .application, 1, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 20);
    try std.testing.expectEqual(@as(usize, 1), env.rec.stream_data_count);
    try std.testing.expectEqual(@as(u64, 0), env.rec.last_stream_id);
    try std.testing.expectEqual(@as(usize, 10), env.rec.last_data_len);
    try std.testing.expectEqualStrings("abcdefghij", env.rec.last_data[0..10]);
    try std.testing.expect(env.rec.last_fin);
    n = try buildClientPacket(conn, .application, 2, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 30);
    try std.testing.expectEqual(@as(usize, 1), env.rec.stream_data_count);
    plen = try encodeTestFrames(&payload_buf, &.{.{ .stream = .{ .stream_id = 4, .offset = 0, .data = "z", .fin = false } }});
    n = try buildClientPacket(conn, .application, 3, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 40);
    try std.testing.expectEqual(@as(usize, 2), env.rec.open_count);
    try std.testing.expectEqual(@as(u64, 4), env.rec.opens[1]);
    var cfg2 = env.config("server00", "client00", "origcid0");
    cfg2.max_stream_data_bidi_remote = 4;
    env.rec = .{};
    const conn2 = try makeEstablished(&env, cfg2);
    defer conn2.deinit();
    plen = try encodeTestFrames(&payload_buf, &.{.{ .stream = .{ .stream_id = 0, .offset = 4, .data = "abcdef", .fin = false } }});
    n = try buildClientPacket(conn2, .application, 0, payload_buf[0..plen], &pkt);
    try std.testing.expectError(error.ProtocolError, conn2.receive(pkt[0..n], 50));
    try std.testing.expectEqual(State.closing, conn2.state);
    try std.testing.expectEqual(@as(u64, 3), conn2.close_error);
    try std.testing.expectEqual(@as(usize, 1), env.rec.on_closes);
}

test "send queue writev stream fin and pending queue flush" {
    var env = try TestEnv.init();
    defer env.deinit();
    const conn = try makeEstablished(&env, env.config("server00", "client00", "origcid0"));
    defer conn.deinit();
    var payload_buf: [128]u8 = undefined;
    var pkt: [512]u8 = undefined;
    var plen = try encodeTestFrames(&payload_buf, &.{.{ .stream = .{ .stream_id = 0, .offset = 0, .data = "", .fin = false } }});
    var n = try buildClientPacket(conn, .application, 0, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 10);
    const res = try conn.writevStream(0, &.{"hello"}, true);
    try std.testing.expectEqual(streams.WriteStatus.ok, res.status);
    try std.testing.expectEqual(@as(usize, 5), res.written);
    try std.testing.expectError(error.StreamStateError, conn.writevStream(0, &.{"x"}, false));
    var out: [1500]u8 = undefined;
    var nout = (try conn.flush(&out, 20)).?;
    var plain: [1500]u8 = undefined;
    var opened = try openServerPacket(conn, .application, out[0..nout], &plain);
    try std.testing.expectEqual(@as(u64, 0), opened.pn);
    var pos: usize = 0;
    var saw_stream = false;
    while (pos < opened.payload_len) {
        const f = try frame.decode(plain[0..opened.payload_len], &pos);
        switch (f) {
            .stream => |s| {
                saw_stream = true;
                try std.testing.expectEqual(@as(u64, 0), s.stream_id);
                try std.testing.expectEqual(@as(u64, 0), s.offset);
                try std.testing.expectEqualStrings("hello", s.data);
                try std.testing.expect(s.fin);
            },
            else => {},
        }
    }
    try std.testing.expect(saw_stream);
    plen = try encodeTestFrames(&payload_buf, &.{.{ .stream = .{ .stream_id = 4, .offset = 0, .data = "", .fin = false } }});
    n = try buildClientPacket(conn, .application, 1, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 25);
    conn.pending.answer(4, "response", 0x2);
    nout = (try conn.flush(&out, 30)).?;
    opened = try openServerPacket(conn, .application, out[0..nout], &plain);
    try std.testing.expectEqual(@as(u64, 1), opened.pn);
    pos = 0;
    saw_stream = false;
    while (pos < opened.payload_len) {
        const f = try frame.decode(plain[0..opened.payload_len], &pos);
        switch (f) {
            .stream => |s| {
                if (s.stream_id == 4) {
                    saw_stream = true;
                    try std.testing.expectEqualStrings("response", s.data);
                    try std.testing.expect(s.fin);
                }
            },
            else => {},
        }
    }
    try std.testing.expect(saw_stream);
    plen = try encodeTestFrames(&payload_buf, &.{.{ .stream = .{ .stream_id = 8, .offset = 0, .data = "", .fin = false } }});
    n = try buildClientPacket(conn, .application, 2, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 35);
    conn.pending.resetStream(8, 0x2);
    nout = (try conn.flush(&out, 40)).?;
    opened = try openServerPacket(conn, .application, out[0..nout], &plain);
    pos = 0;
    var saw_reset = false;
    while (pos < opened.payload_len) {
        const f = try frame.decode(plain[0..opened.payload_len], &pos);
        switch (f) {
            .reset_stream => |r| {
                if (r.stream_id == 8) {
                    saw_reset = true;
                    try std.testing.expectEqual(@as(u64, 0x2), r.error_code);
                    try std.testing.expectEqual(@as(u64, 0), r.final_size);
                }
            },
            else => {},
        }
    }
    try std.testing.expect(saw_reset);
}

test "writev stream would block and write more statuses" {
    var env = try TestEnv.init();
    defer env.deinit();
    var cfg = env.config("server00", "client00", "origcid0");
    cfg.peer_max_stream_data_bidi_local = 4;
    cfg.peer_max_data = 100;
    const conn = try makeEstablished(&env, cfg);
    defer conn.deinit();
    var payload_buf: [128]u8 = undefined;
    var pkt: [512]u8 = undefined;
    var plen = try encodeTestFrames(&payload_buf, &.{.{ .stream = .{ .stream_id = 0, .offset = 0, .data = "", .fin = false } }});
    var n = try buildClientPacket(conn, .application, 0, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 10);
    var res = try conn.writevStream(0, &.{"abcdef"}, false);
    try std.testing.expectEqual(streams.WriteStatus.would_block, res.status);
    try std.testing.expectEqual(@as(usize, 4), res.written);
    plen = try encodeTestFrames(&payload_buf, &.{.{ .max_stream_data = .{ .stream_id = 0, .max_stream_data = 100 } }});
    n = try buildClientPacket(conn, .application, 1, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 20);
    res = try conn.writevStream(0, &.{"ef"}, true);
    try std.testing.expectEqual(streams.WriteStatus.ok, res.status);
    try std.testing.expectEqual(@as(usize, 2), res.written);
    var cfg2 = env.config("server00", "client00", "origcid0");
    cfg2.send_queue_limit = 4;
    cfg2.peer_max_stream_data_bidi_local = 100;
    cfg2.peer_max_data = 100;
    env.rec = .{};
    const conn2 = try makeEstablished(&env, cfg2);
    defer conn2.deinit();
    plen = try encodeTestFrames(&payload_buf, &.{.{ .stream = .{ .stream_id = 0, .offset = 0, .data = "", .fin = false } }});
    n = try buildClientPacket(conn2, .application, 0, payload_buf[0..plen], &pkt);
    try conn2.receive(pkt[0..n], 30);
    res = try conn2.writevStream(0, &.{"abcdef"}, false);
    try std.testing.expectEqual(streams.WriteStatus.write_more, res.status);
    try std.testing.expectEqual(@as(usize, 4), res.written);
}

test "extend flow control emits frames and reset stop return credit once" {
    var env = try TestEnv.init();
    defer env.deinit();
    const conn = try makeEstablished(&env, env.config("server00", "client00", "origcid0"));
    defer conn.deinit();
    var payload_buf: [256]u8 = undefined;
    var pkt: [512]u8 = undefined;
    var plen = try encodeTestFrames(&payload_buf, &.{.{ .stream = .{ .stream_id = 0, .offset = 0, .data = "abcd", .fin = false } }});
    var n = try buildClientPacket(conn, .application, 0, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 10);
    plen = try encodeTestFrames(&payload_buf, &.{.{ .stream = .{ .stream_id = 0, .offset = 6, .data = "efgh", .fin = false } }});
    n = try buildClientPacket(conn, .application, 1, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 20);
    const base_max_data = conn.stream_table.max_data;
    const base_stream_limit = conn.stream_table.get(0).?.recv_local_limit;
    const base_max_streams = conn.stream_table.max_streams_bidi;
    try conn.extendMaxOffset(12);
    try conn.extendMaxStreamOffset(0, 20);
    try conn.extendMaxStreamsBidi(2);
    try std.testing.expectEqual(base_max_data + 12, conn.stream_table.max_data);
    try std.testing.expectEqual(base_stream_limit + 20, conn.stream_table.get(0).?.recv_local_limit);
    try std.testing.expectEqual(base_max_streams + 2, conn.stream_table.max_streams_bidi);
    var out: [1500]u8 = undefined;
    var nout = (try conn.flush(&out, 30)).?;
    var plain: [1500]u8 = undefined;
    var opened = try openServerPacket(conn, .application, out[0..nout], &plain);
    var pos: usize = 0;
    var saw_max_data = false;
    var saw_max_stream_data = false;
    var saw_max_streams = false;
    while (pos < opened.payload_len) {
        const f = try frame.decode(plain[0..opened.payload_len], &pos);
        switch (f) {
            .max_data => |v| {
                saw_max_data = true;
                try std.testing.expectEqual(base_max_data + 12, v);
            },
            .max_stream_data => |m| {
                saw_max_stream_data = true;
                try std.testing.expectEqual(@as(u64, 0), m.stream_id);
                try std.testing.expectEqual(base_stream_limit + 20, m.max_stream_data);
            },
            .max_streams => |m| {
                saw_max_streams = true;
                try std.testing.expect(m.bidi);
                try std.testing.expectEqual(base_max_streams + 2, m.max_streams);
            },
            else => {},
        }
    }
    try std.testing.expect(saw_max_data and saw_max_stream_data and saw_max_streams);
    const before_reset = conn.stream_table.max_data;
    plen = try encodeTestFrames(&payload_buf, &.{.{ .reset_stream = .{ .stream_id = 0, .error_code = 0x2, .final_size = 10 } }});
    n = try buildClientPacket(conn, .application, 2, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 40);
    try std.testing.expectEqual(before_reset + 6, conn.stream_table.max_data);
    try std.testing.expectEqual(@as(usize, 1), env.rec.stream_reset_count);
    try std.testing.expectEqual(@as(u64, 0), env.rec.stream_resets[0].id);
    try std.testing.expectEqual(@as(u64, 0x2), env.rec.stream_resets[0].code);
    plen = try encodeTestFrames(&payload_buf, &.{.{ .reset_stream = .{ .stream_id = 0, .error_code = 0x2, .final_size = 10 } }});
    n = try buildClientPacket(conn, .application, 3, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 50);
    try std.testing.expectEqual(before_reset + 6, conn.stream_table.max_data);
    try std.testing.expectEqual(@as(usize, 1), env.rec.stream_reset_count);
    plen = try encodeTestFrames(&payload_buf, &.{.{ .stream = .{ .stream_id = 4, .offset = 0, .data = "", .fin = false } }});
    n = try buildClientPacket(conn, .application, 4, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 60);
    const res = try conn.writevStream(4, &.{"hello"}, true);
    try std.testing.expectEqual(@as(usize, 5), res.written);
    try std.testing.expectEqual(@as(u64, 5), conn.stream_table.send_used);
    plen = try encodeTestFrames(&payload_buf, &.{.{ .stop_sending = .{ .stream_id = 4, .error_code = 0x3 } }});
    n = try buildClientPacket(conn, .application, 5, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 70);
    try std.testing.expectEqual(@as(usize, 1), env.rec.stop_count);
    try std.testing.expectEqual(@as(u64, 4), env.rec.stops[0].id);
    try std.testing.expectEqual(@as(u64, 0x3), env.rec.stops[0].code);
    try std.testing.expectEqual(@as(u64, 0), conn.stream_table.send_used);
    n = try buildClientPacket(conn, .application, 6, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 80);
    try std.testing.expectEqual(@as(usize, 1), env.rec.stop_count);
    try std.testing.expectEqual(@as(u64, 0), conn.stream_table.send_used);
    nout = (try conn.flush(&out, 90)).?;
    opened = try openServerPacket(conn, .application, out[0..nout], &plain);
    pos = 0;
    var saw_reset = false;
    while (pos < opened.payload_len) {
        const f = try frame.decode(plain[0..opened.payload_len], &pos);
        switch (f) {
            .reset_stream => |r| {
                if (r.stream_id == 4) {
                    saw_reset = true;
                    try std.testing.expectEqual(@as(u64, 0x3), r.error_code);
                }
            },
            else => {},
        }
    }
    try std.testing.expect(saw_reset);
}

test "retry token version and transport params data" {
    const dcid = makeCid("client00");
    const scid = makeCid("server00");
    var raw: [128]u8 = undefined;
    var pos: usize = 0;
    raw[pos] = 0xc0;
    pos += 1;
    std.mem.writeInt(u32, raw[pos..][0..4], types.Version.v1, .big);
    pos += 4;
    raw[pos] = @intCast(dcid.len);
    pos += 1;
    @memcpy(raw[pos..][0..dcid.len], dcid.slice());
    pos += dcid.len;
    raw[pos] = @intCast(scid.len);
    pos += 1;
    @memcpy(raw[pos..][0..scid.len], scid.slice());
    pos += scid.len;
    raw[pos] = 6;
    pos += 1;
    @memcpy(raw[pos..][0..6], "tok123");
    pos += 6;
    pos += try varint.encode(raw[pos..], 20);
    @memset(raw[pos .. pos + 20], 0);
    pos += 20;
    const parsed = try parseClientInitial(raw[0..pos]);
    try std.testing.expectEqual(types.Version.v1, parsed.version);
    try std.testing.expect(parsed.is_initial);
    try std.testing.expect(parsed.dcid.eql(&dcid));
    try std.testing.expect(parsed.scid.eql(&scid));
    try std.testing.expectEqualStrings("tok123", parsed.token);
    try std.testing.expectError(error.InvalidPacket, parseClientInitial(raw[0..3]));
    var unknown: [64]u8 = undefined;
    @memset(&unknown, 0);
    unknown[0] = 0xd0;
    std.mem.writeInt(u32, unknown[1..5], 0xdeadbeef, .big);
    unknown[5] = @intCast(dcid.len);
    @memcpy(unknown[6..][0..dcid.len], dcid.slice());
    var upos: usize = 6 + dcid.len;
    unknown[upos] = @intCast(scid.len);
    upos += 1;
    @memcpy(unknown[upos..][0..scid.len], scid.slice());
    upos += scid.len;
    const bad_parsed = try parseClientInitial(unknown[0..upos]);
    try std.testing.expectEqual(@as(u32, 0xdeadbeef), bad_parsed.version);
    try std.testing.expect(!bad_parsed.is_initial);
    var env = try TestEnv.init();
    defer env.deinit();
    var cfg = env.config("server00", "client00", "origcid0");
    cfg.token = "tok123";
    const retry_cid = makeCid("retrycid");
    cfg.retry_scid = retry_cid;
    const conn = try Connection.init(std.testing.allocator, cfg);
    defer conn.deinit();
    try std.testing.expectEqualStrings("tok123", conn.retryToken());
    try std.testing.expect(conn.original_dcid.eql(&makeCid("origcid0")));
    const local_params = try TransportParams.decode(conn.tls.localParams());
    try std.testing.expect(local_params.original_dcid.?.eql(&conn.original_dcid));
    try std.testing.expect(local_params.initial_scid.?.eql(&conn.local_cid));
    try std.testing.expect(local_params.retry_scid.?.eql(&retry_cid));
    try std.testing.expectError(error.UnsupportedVersion, conn.receive(unknown[0..upos], 10));
    try std.testing.expect(conn.unsupported_version);
    try std.testing.expectEqual(@as(u32, 0xdeadbeef), conn.version);
    var pbuf: [128]u8 = undefined;
    const full = TransportParams{
        .original_dcid = dcid,
        .max_idle_timeout_ms = 30000,
        .max_udp_payload_size = 1200,
        .initial_max_data = 1024 * 1024,
        .initial_max_stream_data_bidi_local = 128 * 1024,
        .initial_max_stream_data_bidi_remote = 96 * 1024,
        .initial_max_stream_data_uni = 16 * 1024,
        .initial_max_streams_bidi = 16,
        .initial_max_streams_uni = 16,
        .ack_delay_exponent = 3,
        .max_ack_delay_ms = 25,
        .disable_active_migration = true,
        .active_connection_id_limit = 2,
        .initial_scid = scid,
        .retry_scid = retry_cid,
        .max_datagram_frame_size = 1200,
    };
    const enc_len = try full.encode(&pbuf);
    const dec = try TransportParams.decode(pbuf[0..enc_len]);
    try std.testing.expect(dec.original_dcid.?.eql(&dcid));
    try std.testing.expectEqual(@as(u64, 1024 * 1024), dec.initial_max_data);
    try std.testing.expectEqual(@as(u64, 96 * 1024), dec.initial_max_stream_data_bidi_remote);
    try std.testing.expectEqual(@as(u64, 16), dec.initial_max_streams_bidi);
    try std.testing.expect(dec.disable_active_migration);
    try std.testing.expect(dec.initial_scid.?.eql(&scid));
    try std.testing.expect(dec.retry_scid.?.eql(&retry_cid));
    try std.testing.expectEqual(@as(u64, 1200), dec.max_datagram_frame_size);
    const dup = [_]u8{ 0x04, 0x01, 0x01, 0x04, 0x01, 0x02 };
    try std.testing.expectError(error.TransportParameterError, TransportParams.decode(&dup));
    const dup20 = [_]u8{ 0x20, 0x01, 0x01, 0x20, 0x01, 0x02 };
    try std.testing.expectError(error.TransportParameterError, TransportParams.decode(&dup20));
    try std.testing.expectError(error.InvalidPacket, TransportParams.decode(pbuf[0..3]));
}

test "close behavior local remote and application" {
    var env = try TestEnv.init();
    defer env.deinit();
    var cfg = env.config("server00", "client00", "origcid0");
    cfg.close_timeout_ns = 300;
    const conn = try makeEstablished(&env, cfg);
    defer conn.deinit();
    conn.close(100, 0x12, "bye");
    try std.testing.expectEqual(State.closing, conn.state);
    try std.testing.expectEqual(@as(usize, 1), env.rec.on_closes);
    try std.testing.expectEqual(@as(u64, 0x12), conn.close_error);
    try std.testing.expectEqual(conn.closing_started.? + conn.close_timeout_ns, conn.nextExpiry().?);
    var out: [1500]u8 = undefined;
    const nout = (try conn.flush(&out, 101)).?;
    var plain: [1500]u8 = undefined;
    const opened = try openServerPacket(conn, .application, out[0..nout], &plain);
    var pos: usize = 0;
    var saw_close = false;
    while (pos < opened.payload_len) {
        const f = try frame.decode(plain[0..opened.payload_len], &pos);
        switch (f) {
            .connection_close => |cc| {
                saw_close = true;
                try std.testing.expectEqual(@as(u64, 0x12), cc.error_code);
                try std.testing.expectEqual(@as(?u64, 0), cc.frame_type);
                try std.testing.expectEqualStrings("bye", cc.reason);
                try std.testing.expect(!cc.is_application);
            },
            else => {},
        }
    }
    try std.testing.expect(saw_close);
    try conn.handleExpiry(401);
    try std.testing.expectEqual(State.draining, conn.state);
    try conn.handleExpiry(702);
    try std.testing.expect(conn.expired);
    var env2 = try TestEnv.init();
    defer env2.deinit();
    var cfg2 = env2.config("server00", "client00", "origcid0");
    cfg2.close_timeout_ns = 300;
    const conn2 = try makeEstablished(&env2, cfg2);
    defer conn2.deinit();
    var payload_buf: [128]u8 = undefined;
    var pkt: [512]u8 = undefined;
    const plen = try encodeTestFrames(&payload_buf, &.{.{ .connection_close = .{
        .error_code = 0x99,
        .frame_type = null,
        .reason = "remote",
        .is_application = true,
    } }});
    const n = try buildClientPacket(conn2, .application, 0, payload_buf[0..plen], &pkt);
    try conn2.receive(pkt[0..n], 50);
    try std.testing.expectEqual(State.draining, conn2.state);
    try std.testing.expectEqual(@as(u64, 0x99), conn2.close_error);
    try std.testing.expect(conn2.close_is_application);
    try std.testing.expectEqual(@as(usize, 1), env2.rec.on_closes);
    try std.testing.expect((try conn2.flush(&out, 60)) == null);
    var ping_buf: [32]u8 = undefined;
    const ping_len = try encodeTestFrames(&ping_buf, &.{.{ .ping = {} }});
    const n2 = try buildClientPacket(conn2, .application, 1, ping_buf[0..ping_len], &pkt);
    try conn2.receive(pkt[0..n2], 70);
    try std.testing.expectEqual(State.draining, conn2.state);
    try conn2.handleExpiry(51 + 300);
    try std.testing.expect(conn2.expired);
    var env3 = try TestEnv.init();
    defer env3.deinit();
    const conn3 = try makeEstablished(&env3, env3.config("server00", "client00", "origcid0"));
    defer conn3.deinit();
    conn3.closeApplication(200, 0x42, "app");
    const n3 = (try conn3.flush(&out, 201)).?;
    const opened3 = try openServerPacket(conn3, .application, out[0..n3], &plain);
    var pos3: usize = 0;
    var saw_app = false;
    while (pos3 < opened3.payload_len) {
        const f = try frame.decode(plain[0..opened3.payload_len], &pos3);
        switch (f) {
            .connection_close => |cc| {
                saw_app = true;
                try std.testing.expect(cc.is_application);
                try std.testing.expectEqual(@as(u64, 0x42), cc.error_code);
                try std.testing.expectEqualStrings("app", cc.reason);
            },
            else => {},
        }
    }
    try std.testing.expect(saw_app);
}

test "expiry timers and pto retransmission ack" {
    var env = try TestEnv.init();
    defer env.deinit();
    var cfg = env.config("server00", "client00", "origcid0");
    cfg.pto_ns = 100;
    cfg.idle_timeout_ns = 1000;
    const conn = try makeEstablished(&env, cfg);
    defer conn.deinit();
    var payload_buf: [256]u8 = undefined;
    var pkt: [512]u8 = undefined;
    const plen = try encodeTestFrames(&payload_buf, &.{.{ .stream = .{ .stream_id = 0, .offset = 0, .data = "", .fin = true } }});
    var n = try buildClientPacket(conn, .application, 0, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 1000);
    const res = try conn.writevStream(0, &.{"hello"}, true);
    try std.testing.expectEqual(@as(usize, 5), res.written);
    var out: [1500]u8 = undefined;
    var nout = (try conn.flush(&out, 1000)).?;
    var plain: [1500]u8 = undefined;
    var opened = try openServerPacket(conn, .application, out[0..nout], &plain);
    try std.testing.expectEqual(@as(u64, 0), opened.pn);
    try std.testing.expectEqual(@as(usize, 1), conn.spaces[2].sent.items.len);
    try std.testing.expectEqual(@as(?u64, 1100), conn.pto_deadline);
    try std.testing.expectEqual(@as(?u64, 1100), conn.nextExpiry());
    try conn.handleExpiry(1100);
    try std.testing.expectEqual(@as(usize, 0), conn.spaces[2].sent.items.len);
    try std.testing.expectEqual(@as(u32, 1), conn.pto_count);
    try std.testing.expectEqual(@as(?u64, 1300), conn.pto_deadline);
    nout = (try conn.flush(&out, 1100)).?;
    opened = try openServerPacket(conn, .application, out[0..nout], &plain);
    try std.testing.expectEqual(@as(u64, 1), opened.pn);
    var pos: usize = 0;
    var saw_stream = false;
    while (pos < opened.payload_len) {
        const f = try frame.decode(plain[0..opened.payload_len], &pos);
        switch (f) {
            .stream => |s| {
                if (s.stream_id == 0 and s.offset == 0) {
                    saw_stream = true;
                    try std.testing.expectEqualStrings("hello", s.data);
                    try std.testing.expect(s.fin);
                }
            },
            else => {},
        }
    }
    try std.testing.expect(saw_stream);
    try std.testing.expectEqual(@as(usize, 1), conn.spaces[2].sent.items.len);
    const ack_payload = try encodeTestFrames(&payload_buf, &.{.{ .ack = .{
        .largest_ack = 1,
        .ack_delay = 0,
        .first_ack_range = 1,
        .range_count = 0,
        .ecn_counts = null,
        .remaining = &.{},
    } }});
    n = try buildClientPacket(conn, .application, 1, payload_buf[0..ack_payload], &pkt);
    try conn.receive(pkt[0..n], 1120);
    try std.testing.expectEqual(@as(usize, 1), env.rec.ack_count);
    try std.testing.expectEqual(@as(u64, 0), env.rec.acks[0].id);
    try std.testing.expectEqual(@as(u64, 5), env.rec.acks[0].len);
    try std.testing.expectEqual(@as(usize, 1), env.rec.close_count);
    try std.testing.expectEqual(@as(u64, 0), env.rec.closes[0]);
    try std.testing.expectEqual(@as(usize, 0), conn.spaces[2].sent.items.len);
    try std.testing.expect(conn.pto_deadline == null);
    try std.testing.expect((try conn.flush(&out, 1130)) == null);
    try conn.handleExpiry(1120 + 1000 + 1);
    try std.testing.expectEqual(State.draining, conn.state);
    try std.testing.expect(conn.expired);
    try std.testing.expectEqual(@as(usize, 1), env.rec.on_closes);
}

test "handler flush callback queues answer" {
    var env = try TestEnv.init();
    defer env.deinit();
    const conn = try makeEstablished(&env, env.config("server00", "client00", "origcid0"));
    defer conn.deinit();
    var payload_buf: [64]u8 = undefined;
    var pkt: [512]u8 = undefined;
    const plen = try encodeTestFrames(&payload_buf, &.{.{ .stream = .{ .stream_id = 0, .offset = 0, .data = "", .fin = false } }});
    const n = try buildClientPacket(conn, .application, 0, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 10);
    env.rec.flush_answer_stream = 0;
    env.rec.flush_answer_bytes = "auto";
    var out: [1500]u8 = undefined;
    const nout = (try conn.flush(&out, 20)).?;
    try std.testing.expect(env.rec.flushes >= 1);
    var plain: [1500]u8 = undefined;
    const opened = try openServerPacket(conn, .application, out[0..nout], &plain);
    var pos: usize = 0;
    var saw_stream = false;
    while (pos < opened.payload_len) {
        const f = try frame.decode(plain[0..opened.payload_len], &pos);
        switch (f) {
            .stream => |s| {
                if (s.stream_id == 0) {
                    saw_stream = true;
                    try std.testing.expectEqualStrings("auto", s.data);
                    try std.testing.expect(s.fin);
                }
            },
            else => {},
        }
    }
    try std.testing.expect(saw_stream);
}

test "stream reset event without callback" {
    var env = try TestEnv.init();
    defer env.deinit();
    var cfg = env.config("server00", "client00", "origcid0");
    cfg.handler = env.rec.handlerWithoutReset();
    const conn = try makeEstablished(&env, cfg);
    defer conn.deinit();
    var payload_buf: [64]u8 = undefined;
    var pkt: [512]u8 = undefined;
    const plen = try encodeTestFrames(&payload_buf, &.{.{ .reset_stream = .{ .stream_id = 0, .error_code = 0x9, .final_size = 0 } }});
    const n = try buildClientPacket(conn, .application, 0, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 10);
    try std.testing.expectEqual(@as(usize, 1), env.rec.reset_events);
    try std.testing.expectEqual(@as(u64, 0), env.rec.last_reset_stream);
    try std.testing.expectEqual(@as(usize, 0), env.rec.stream_reset_count);
    try std.testing.expectEqual(@as(usize, 1), env.rec.open_count);
}

test "datagrams send receive and pending queue bounds" {
    var env = try TestEnv.init();
    defer env.deinit();
    var cfg = env.config("server00", "client00", "origcid0");
    cfg.peer_max_datagram_frame_size = 1200;
    const conn = try makeEstablished(&env, cfg);
    defer conn.deinit();
    try conn.sendDatagram("ping");
    var out: [1500]u8 = undefined;
    const nout = (try conn.flush(&out, 20)).?;
    var plain: [1500]u8 = undefined;
    const opened = try openServerPacket(conn, .application, out[0..nout], &plain);
    try std.testing.expect(opened.payload_len >= 6);
    try std.testing.expectEqual(@as(u8, 0x30), plain[0]);
    const dl = try varint.decode(plain[1..opened.payload_len]);
    try std.testing.expectEqual(@as(u64, 4), dl.value);
    try std.testing.expectEqualStrings("ping", plain[1 + dl.len .. 1 + dl.len + 4]);
    var raw: [16]u8 = undefined;
    raw[0] = 0x30;
    raw[1] = 4;
    @memcpy(raw[2..6], "pong");
    var pkt: [512]u8 = undefined;
    const n = try buildClientPacket(conn, .application, 0, raw[0..6], &pkt);
    try conn.receive(pkt[0..n], 30);
    const got = conn.takeReceivedDatagram().?;
    try std.testing.expectEqualStrings("pong", got);
    try std.testing.expect(conn.takeReceivedDatagram() == null);
    try std.testing.expect(@sizeOf(PendingQueue) < 128);
    var q = PendingQueue{ .allocator = std.testing.allocator };
    defer q.deinit();
    q.answer(0, "a", 2);
    q.resetStream(4, 2);
    try std.testing.expectEqual(@as(usize, 2), q.entries.items.len);
    try std.testing.expect(!q.entries.items[0].reset);
    try std.testing.expectEqual(@as(usize, 1), q.entries.items[0].response.len);
    try std.testing.expect(q.entries.items[1].reset);
    try std.testing.expectEqual(@as(u64, 4), q.entries.items[1].stream_id);
    var i: usize = q.entries.items.len;
    while (i < PendingQueue.max_entries) : (i += 1) q.answer(@intCast(i), "b", 2);
    q.answer(99, "overflow", 2);
    q.resetStream(100, 2);
    try std.testing.expectEqual(PendingQueue.max_entries, q.entries.items.len);
    try std.testing.expectEqual(@as(usize, 2), q.dropped);
}

test "handshake done coalesced datagram and crypto queues" {
    var env = try TestEnv.init();
    defer env.deinit();
    const conn = try Connection.init(std.testing.allocator, env.config("server00", "client00", "origcid0"));
    defer conn.deinit();
    try std.testing.expect(conn.onCryptoData(.initial, "hello"));
    const secret: [32]u8 = @splat(0x41);
    try conn.installSecret(.handshake, &secret, &secret, .aes_128_gcm_sha256);
    try std.testing.expect(conn.onCryptoData(.handshake, "world"));
    var out: [1500]u8 = undefined;
    const n = (try conn.flush(&out, 50)).?;
    try std.testing.expect(n >= 1200);
    var plain: [1500]u8 = undefined;
    const first = try openServerPacket(conn, .initial, out[0..n], &plain);
    var pos: usize = 0;
    var saw_hello = false;
    while (pos < first.payload_len) {
        const f = try frame.decode(plain[0..first.payload_len], &pos);
        switch (f) {
            .crypto => |c| {
                if (std.mem.eql(u8, c.data, "hello")) saw_hello = true;
            },
            else => {},
        }
    }
    try std.testing.expect(saw_hello);
    try std.testing.expect(first.consumed < n);
    const second = try openServerPacket(conn, .handshake, out[first.consumed..n], &plain);
    pos = 0;
    var saw_world = false;
    while (pos < second.payload_len) {
        const f = try frame.decode(plain[0..second.payload_len], &pos);
        switch (f) {
            .crypto => |c| {
                if (std.mem.eql(u8, c.data, "world")) saw_world = true;
            },
            else => {},
        }
    }
    try std.testing.expect(saw_world);
    try std.testing.expectEqual(n - first.consumed, second.consumed);
    var env2 = try TestEnv.init();
    defer env2.deinit();
    const conn2 = try Connection.init(std.testing.allocator, env2.config("server00", "client00", "origcid0"));
    defer conn2.deinit();
    const rx_secret: [32]u8 = @splat(0x51);
    const tx_secret: [32]u8 = @splat(0x52);
    try conn2.installSecret(.handshake, &rx_secret, &tx_secret, .aes_128_gcm_sha256);
    try conn2.installSecret(.application, &rx_secret, &tx_secret, .aes_128_gcm_sha256);
    conn2.tls.handshake_complete = true;
    try conn2.checkHandshakeComplete(100);
    try std.testing.expectEqual(State.established, conn2.state);
    try std.testing.expectEqual(@as(usize, 1), env2.rec.handshakes);
    const n2 = (try conn2.flush(&out, 101)).?;
    const opened2 = try openServerPacket(conn2, .application, out[0..n2], &plain);
    pos = 0;
    var saw_done = false;
    while (pos < opened2.payload_len) {
        const f = try frame.decode(plain[0..opened2.payload_len], &pos);
        switch (f) {
            .handshake_done => saw_done = true,
            else => {},
        }
    }
    try std.testing.expect(saw_done);
}

test "open uni streams max streams and max data frames" {
    var env = try TestEnv.init();
    defer env.deinit();
    var cfg = env.config("server00", "client00", "origcid0");
    cfg.peer_max_streams_uni = 2;
    cfg.peer_max_stream_data_uni = 100;
    cfg.peer_max_stream_data_bidi_local = 10;
    cfg.peer_max_data = 8;
    const conn = try makeEstablished(&env, cfg);
    defer conn.deinit();
    const uni0 = try conn.openUniStream();
    const uni1 = try conn.openUniStream();
    try std.testing.expectEqual(@as(u64, 3), uni0);
    try std.testing.expectEqual(@as(u64, 7), uni1);
    try std.testing.expectError(error.StreamLimitError, conn.openUniStream());
    var payload_buf: [128]u8 = undefined;
    var pkt: [512]u8 = undefined;
    var plen = try encodeTestFrames(&payload_buf, &.{.{ .max_streams = .{ .bidi = false, .max_streams = 4 } }});
    var n = try buildClientPacket(conn, .application, 0, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 10);
    const uni2 = try conn.openUniStream();
    try std.testing.expectEqual(@as(u64, 11), uni2);
    var res = try conn.writevStream(uni0, &.{"ctl"}, true);
    try std.testing.expectEqual(streams.WriteStatus.ok, res.status);
    var out: [1500]u8 = undefined;
    const nout = (try conn.flush(&out, 20)).?;
    var plain: [1500]u8 = undefined;
    const opened = try openServerPacket(conn, .application, out[0..nout], &plain);
    var pos: usize = 0;
    var saw_uni_stream = false;
    while (pos < opened.payload_len) {
        const f = try frame.decode(plain[0..opened.payload_len], &pos);
        switch (f) {
            .stream => |s| {
                if (s.stream_id == uni0) {
                    saw_uni_stream = true;
                    try std.testing.expectEqualStrings("ctl", s.data);
                    try std.testing.expect(s.fin);
                }
            },
            else => {},
        }
    }
    try std.testing.expect(saw_uni_stream);
    plen = try encodeTestFrames(&payload_buf, &.{.{ .stream = .{ .stream_id = 0, .offset = 0, .data = "", .fin = false } }});
    n = try buildClientPacket(conn, .application, 1, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 30);
    res = try conn.writevStream(0, &.{"abcdef"}, false);
    try std.testing.expectEqual(streams.WriteStatus.would_block, res.status);
    try std.testing.expectEqual(@as(usize, 5), res.written);
    try std.testing.expectEqual(@as(u64, 8), conn.stream_table.send_used);
    plen = try encodeTestFrames(&payload_buf, &.{
        .{ .max_data = 20 },
        .{ .max_stream_data = .{ .stream_id = 0, .max_stream_data = 20 } },
    });
    n = try buildClientPacket(conn, .application, 2, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 40);
    try std.testing.expectEqual(@as(u64, 20), conn.stream_table.peer_max_data);
    try std.testing.expectEqual(@as(u64, 20), conn.stream_table.get(0).?.send_window_limit);
    res = try conn.writevStream(0, &.{"gh"}, false);
    try std.testing.expectEqual(streams.WriteStatus.ok, res.status);
    try std.testing.expectEqual(@as(usize, 2), res.written);
    try std.testing.expectEqual(@as(u64, 10), conn.stream_table.send_used);
    try std.testing.expectError(error.StreamStateError, conn.writevStream(2, &.{"x"}, false));
}

test "frame space allowlist rejects forbidden frames before handshake" {
    var env = try TestEnv.init();
    defer env.deinit();
    const forbidden = [_]frame.Frame{
        .{ .stream = .{ .stream_id = 0, .offset = 0, .data = "x", .fin = false } },
        .{ .reset_stream = .{ .stream_id = 0, .error_code = 1, .final_size = 0 } },
        .{ .stop_sending = .{ .stream_id = 0, .error_code = 1 } },
        .{ .max_data = 100 },
        .{ .max_stream_data = .{ .stream_id = 0, .max_stream_data = 100 } },
        .{ .max_streams = .{ .bidi = true, .max_streams = 10 } },
        .{ .handshake_done = {} },
        .{ .path_challenge = @as([8]u8, @splat(0)) },
    };
    for (forbidden) |f| {
        for ([_]types.PacketNumberSpace{ .initial, .handshake }) |space| {
            env.rec = .{};
            const conn = try Connection.init(std.testing.allocator, env.config("server00", "client00", "origcid0"));
            defer conn.deinit();
            if (space == .handshake) {
                const rx: [32]u8 = @splat(0x61);
                const tx: [32]u8 = @splat(0x62);
                try conn.installSecret(.handshake, &rx, &tx, .aes_128_gcm_sha256);
            }
            var payload_buf: [256]u8 = undefined;
            const plen = try encodeTestFrames(&payload_buf, &.{f});
            var pkt: [512]u8 = undefined;
            const n = try buildClientPacket(conn, space, 0, payload_buf[0..plen], &pkt);
            try std.testing.expectError(error.ProtocolError, conn.receive(pkt[0..n], 10));
            try std.testing.expectEqual(State.closing, conn.state);
            try std.testing.expectEqual(@as(u64, 0x0a), conn.close_error);
            try std.testing.expectEqual(@as(usize, 0), env.rec.stream_data_count);
            try std.testing.expectEqual(@as(usize, 0), env.rec.open_count);
        }
    }
    for ([_]types.PacketNumberSpace{ .initial, .handshake }) |space| {
        env.rec = .{};
        const conn = try Connection.init(std.testing.allocator, env.config("server00", "client00", "origcid0"));
        defer conn.deinit();
        if (space == .handshake) {
            const rx: [32]u8 = @splat(0x63);
            const tx: [32]u8 = @splat(0x64);
            try conn.installSecret(.handshake, &rx, &tx, .aes_128_gcm_sha256);
        }
        const raw = [_]u8{ 0x30, 1, 'x' };
        var pkt: [512]u8 = undefined;
        const n = try buildClientPacket(conn, space, 0, &raw, &pkt);
        try std.testing.expectError(error.ProtocolError, conn.receive(pkt[0..n], 10));
        try std.testing.expectEqual(State.closing, conn.state);
        try std.testing.expectEqual(@as(u64, 0x0a), conn.close_error);
        try std.testing.expectEqual(@as(usize, 0), env.rec.stream_data_count);
    }
}

test "application stream requires established state" {
    var env = try TestEnv.init();
    defer env.deinit();
    const conn = try Connection.init(std.testing.allocator, env.config("server00", "client00", "origcid0"));
    defer conn.deinit();
    const rx: [32]u8 = @splat(0x21);
    const tx: [32]u8 = @splat(0x22);
    try conn.installSecret(.handshake, &rx, &tx, .aes_128_gcm_sha256);
    try conn.installSecret(.application, &rx, &tx, .aes_128_gcm_sha256);
    try std.testing.expectEqual(State.handshake, conn.state);
    var payload_buf: [128]u8 = undefined;
    const plen = try encodeTestFrames(&payload_buf, &.{.{ .stream = .{ .stream_id = 0, .offset = 0, .data = "x", .fin = false } }});
    var pkt: [512]u8 = undefined;
    const n = try buildClientPacket(conn, .application, 0, payload_buf[0..plen], &pkt);
    try std.testing.expectError(error.ProtocolError, conn.receive(pkt[0..n], 10));
    try std.testing.expectEqual(State.closing, conn.state);
    try std.testing.expectEqual(@as(u64, 0x0a), conn.close_error);
    try std.testing.expectEqual(@as(usize, 0), env.rec.stream_data_count);
    try std.testing.expectEqual(@as(usize, 0), env.rec.open_count);
}

test "packet key direction and space gating rejects mismatched keys" {
    var env = try TestEnv.init();
    defer env.deinit();
    const conn = try Connection.init(std.testing.allocator, env.config("server00", "client00", "origcid0"));
    defer conn.deinit();
    const rx: [32]u8 = @splat(0x71);
    const tx: [32]u8 = @splat(0x72);
    try conn.installSecret(.handshake, &rx, &tx, .aes_128_gcm_sha256);
    var payload_buf: [64]u8 = undefined;
    const plen = try encodeTestFrames(&payload_buf, &.{.{ .ping = {} }});
    var pkt: [512]u8 = undefined;
    const bad_space = try buildClientPacketWithKeys(conn, .initial, 0, payload_buf[0..plen], &conn.keys[1].rx.?, &pkt);
    var failed = false;
    conn.receive(pkt[0..bad_space], 10) catch {
        failed = true;
    };
    try std.testing.expect(failed);
    try std.testing.expectEqual(State.handshake, conn.state);
    const conn2 = try makeEstablished(&env, env.config("server00", "client00", "origcid0"));
    defer conn2.deinit();
    const bad_dir = try buildClientPacketWithKeys(conn2, .application, 0, payload_buf[0..plen], &conn2.keys[2].tx.?, &pkt);
    failed = false;
    conn2.receive(pkt[0..bad_dir], 20) catch {
        failed = true;
    };
    try std.testing.expect(failed);
    try std.testing.expectEqual(State.established, conn2.state);
    try std.testing.expect(!conn2.spaces[2].ack_needed);
    const good = try buildClientPacket(conn2, .application, 0, payload_buf[0..plen], &pkt);
    try conn2.receive(pkt[0..good], 21);
    try std.testing.expect(conn2.spaces[2].ack_needed);
}

test "unauthenticated initial cannot poison retry token" {
    var env = try TestEnv.init();
    defer env.deinit();
    const conn = try Connection.init(std.testing.allocator, env.config("server00", "client00", "origcid0"));
    defer conn.deinit();
    var payload_buf: [64]u8 = undefined;
    const plen = try encodeTestFrames(&payload_buf, &.{.{ .ping = {} }});
    var pkt: [512]u8 = undefined;
    const bad = try buildClientPacketToken(conn, .initial, 0, payload_buf[0..plen], "poison", &pkt);
    pkt[bad - 1] ^= 0xff;
    try std.testing.expectError(error.DecryptionFailed, conn.receive(pkt[0..bad], 10));
    try std.testing.expectEqualStrings("", conn.retryToken());
    try std.testing.expect(conn.spaces[0].largest_recv == null);
    const good = try buildClientPacketToken(conn, .initial, 0, payload_buf[0..plen], "goodtok", &pkt);
    try conn.receive(pkt[0..good], 20);
    try std.testing.expectEqualStrings("goodtok", conn.retryToken());
}

test "ack frame bounded with many gaps and never blocks flush" {
    var env = try TestEnv.init();
    defer env.deinit();
    const conn = try Connection.init(std.testing.allocator, env.config("server00", "client00", "origcid0"));
    defer conn.deinit();
    var payload_buf: [32]u8 = undefined;
    const plen = try encodeTestFrames(&payload_buf, &.{.{ .ping = {} }});
    var pkt: [512]u8 = undefined;
    const spacing: u64 = (1 << 30) + 16;
    var pn: u64 = 0;
    var expected_largest: u64 = 0;
    var i: usize = 0;
    while (i < 70) : (i += 1) {
        const n = try buildClientPacket(conn, .initial, pn, payload_buf[0..plen], &pkt);
        try conn.receive(pkt[0..n], 100 + @as(u64, @intCast(i)));
        expected_largest = pn;
        pn += spacing;
    }
    try std.testing.expectEqual(expected_largest, conn.spaces[0].largest_recv.?);
    try std.testing.expect(conn.spaces[0].recv_ranges.items.len <= max_recv_ranges);
    try std.testing.expect(conn.spaces[0].ack_needed);
    const base_ack = conn.buildAckFrame(0, &.{}).?;
    try std.testing.expectEqual(@as(u64, 0), base_ack.range_count);
    try std.testing.expectEqual(@as(usize, 0), base_ack.remaining.len);
    var out: [1500]u8 = undefined;
    const nout = (try conn.flush(&out, 200)).?;
    var plain: [1500]u8 = undefined;
    const opened = try openServerPacket(conn, .initial, out[0..nout], &plain);
    var pos: usize = 0;
    var saw_ack = false;
    var ack_ranges: u64 = 0;
    while (pos < opened.payload_len) {
        const f = try frame.decode(plain[0..opened.payload_len], &pos);
        switch (f) {
            .ack => |a| {
                saw_ack = true;
                try std.testing.expectEqual(expected_largest, a.largest_ack);
                try std.testing.expect(a.range_count <= max_recv_ranges - 1);
                try std.testing.expect(a.remaining.len <= 256);
                ack_ranges = a.range_count;
                const first = try a.firstRange();
                try std.testing.expectEqual(expected_largest, first.largest);
                try std.testing.expectEqual(expected_largest, first.smallest);
            },
            .padding => {},
            else => {},
        }
    }
    try std.testing.expect(saw_ack);
    try std.testing.expect(ack_ranges > 0);
    try std.testing.expect((try conn.flush(&out, 201)) == null);
}

test "ack with more than 32 ranges is truncated and processed" {
    var env = try TestEnv.init();
    defer env.deinit();
    const conn = try makeEstablished(&env, env.config("server00", "client00", "origcid0"));
    defer conn.deinit();
    conn.spaces[2].next_pn = 99;
    try conn.queueControl(2, .ping);
    var out: [256]u8 = undefined;
    const nout = (try conn.flush(&out, 100)).?;
    try std.testing.expect(nout > 0);
    try std.testing.expectEqual(@as(usize, 1), conn.spaces[2].sent.items.len);
    var remaining: [80]u8 = @splat(0);
    var payload_buf: [256]u8 = undefined;
    const plen = try encodeTestFrames(&payload_buf, &.{.{ .ack = .{
        .largest_ack = 99,
        .ack_delay = 0,
        .first_ack_range = 0,
        .range_count = 40,
        .ecn_counts = null,
        .remaining = &remaining,
    } }});
    var pkt: [512]u8 = undefined;
    const n = try buildClientPacket(conn, .application, 0, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 200);
    try std.testing.expectEqual(State.established, conn.state);
    try std.testing.expectEqual(@as(u64, 0), conn.close_error);
    try std.testing.expectEqual(@as(usize, 0), conn.spaces[2].sent.items.len);
    try std.testing.expectEqual(@as(?u64, 99), conn.spaces[2].largest_acked);
}

test "max stream data and stop sending for unknown or retired streams are ignored" {
    var env = try TestEnv.init();
    defer env.deinit();
    const conn = try makeEstablished(&env, env.config("server00", "client00", "origcid0"));
    defer conn.deinit();
    var payload_buf: [128]u8 = undefined;
    var pkt: [512]u8 = undefined;
    var plen = try encodeTestFrames(&payload_buf, &.{.{ .max_stream_data = .{ .stream_id = 0, .max_stream_data = 256 * 1024 } }});
    var n = try buildClientPacket(conn, .application, 0, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 10);
    try std.testing.expectEqual(State.established, conn.state);
    try std.testing.expectEqual(@as(u64, 0), conn.close_error);
    plen = try encodeTestFrames(&payload_buf, &.{.{ .stop_sending = .{ .stream_id = 0, .error_code = 0x5 } }});
    n = try buildClientPacket(conn, .application, 1, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 20);
    try std.testing.expectEqual(State.established, conn.state);
    try std.testing.expectEqual(@as(u64, 0), conn.close_error);
    plen = try encodeTestFrames(&payload_buf, &.{.{ .stream = .{ .stream_id = 0, .offset = 0, .data = "x", .fin = true } }});
    n = try buildClientPacket(conn, .application, 2, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 30);
    const stream = conn.stream_table.get(0).?;
    plen = try encodeTestFrames(&payload_buf, &.{.{ .max_stream_data = .{ .stream_id = 0, .max_stream_data = 256 * 1024 } }});
    n = try buildClientPacket(conn, .application, 3, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 40);
    try std.testing.expectEqual(@as(u64, 256 * 1024), stream.send_window_limit);
    stream.reset_acked = true;
    try std.testing.expect(conn.stream_table.retireIfClosed(0));
    plen = try encodeTestFrames(&payload_buf, &.{
        .{ .max_stream_data = .{ .stream_id = 0, .max_stream_data = 512 * 1024 } },
        .{ .stop_sending = .{ .stream_id = 0, .error_code = 0x5 } },
    });
    n = try buildClientPacket(conn, .application, 4, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 50);
    try std.testing.expectEqual(State.established, conn.state);
    try std.testing.expectEqual(@as(u64, 0), conn.close_error);
}

test "flow control control frames coalesce to latest per stream" {
    var env = try TestEnv.init();
    defer env.deinit();
    const conn = try makeEstablished(&env, env.config("server00", "client00", "origcid0"));
    defer conn.deinit();
    _ = try conn.stream_table.openPeerUpTo(4);
    const base_data = conn.stream_table.max_data;
    const base0 = conn.stream_table.get(0).?.recv_local_limit;
    const base4 = conn.stream_table.get(4).?.recv_local_limit;
    var i: usize = 0;
    while (i < 100) : (i += 1) {
        try conn.extendMaxOffset(1);
        try conn.extendMaxStreamOffset(0, 1);
        try conn.extendMaxStreamOffset(4, 1);
    }
    try std.testing.expectEqual(@as(usize, 3), conn.pending_control[2].items.len);
    var saw_max_data = false;
    var saw0 = false;
    var saw4 = false;
    for (conn.pending_control[2].items) |qf| {
        switch (qf) {
            .max_data => |v| {
                saw_max_data = true;
                try std.testing.expectEqual(base_data + 100, v);
            },
            .max_stream_data => |m| {
                if (m.stream_id == 0) {
                    saw0 = true;
                    try std.testing.expectEqual(base0 + 100, m.value);
                } else if (m.stream_id == 4) {
                    saw4 = true;
                    try std.testing.expectEqual(base4 + 100, m.value);
                } else {
                    try std.testing.expect(false);
                }
            },
            else => try std.testing.expect(false),
        }
    }
    try std.testing.expect(saw_max_data and saw0 and saw4);
    var out: [1500]u8 = undefined;
    try std.testing.expect((try conn.flush(&out, 10)) != null);
    try std.testing.expectEqual(@as(usize, 0), conn.pending_control[2].items.len);
}

test "send datagram requires peer advertised max datagram frame size" {
    var env = try TestEnv.init();
    defer env.deinit();
    const conn = try makeEstablished(&env, env.config("server00", "client00", "origcid0"));
    defer conn.deinit();
    try std.testing.expectEqual(@as(u64, 0), conn.peer_max_datagram_frame_size);
    try std.testing.expectError(error.InvalidState, conn.sendDatagram("x"));
    var params_buf: [128]u8 = undefined;
    const no_dgram = TransportParams{
        .initial_max_data = 1024 * 1024,
        .initial_max_streams_bidi = 16,
        .initial_max_streams_uni = 16,
        .initial_max_stream_data_bidi_local = 128 * 1024,
        .initial_max_stream_data_bidi_remote = 128 * 1024,
        .initial_max_stream_data_uni = 16 * 1024,
        .initial_scid = conn.remote_cid,
    };
    const len = try no_dgram.encode(&params_buf);
    try conn.installRemoteParams(params_buf[0..len]);
    try std.testing.expectEqual(@as(u64, 0), conn.peer_max_datagram_frame_size);
    try std.testing.expectError(error.InvalidState, conn.sendDatagram("x"));
    var with_dgram = no_dgram;
    with_dgram.max_datagram_frame_size = 1200;
    const len2 = try with_dgram.encode(&params_buf);
    try conn.installRemoteParams(params_buf[0..len2]);
    try std.testing.expectEqual(@as(u64, 1200), conn.peer_max_datagram_frame_size);
    try conn.sendDatagram("x");
}

test "application key update accepts old receive keys until grace expires" {
    var env = try TestEnv.init();
    defer env.deinit();
    const conn = try makeEstablished(&env, env.config("server00", "client00", "origcid0"));
    defer conn.deinit();
    const old_keys = conn.keys[2].rx.?;
    var payload_buf: [64]u8 = undefined;
    const plen = try encodeTestFrames(&payload_buf, &.{.{ .ping = {} }});
    var old_pkt: [256]u8 = undefined;
    const old_len = try buildClientPacketWithKeys(conn, .application, 0, payload_buf[0..plen], &old_keys, &old_pkt);
    const next_secret: [32]u8 = @splat(0x45);
    try conn.installSecret(.application, &next_secret, &next_secret, .aes_128_gcm_sha256);
    var new_pkt: [256]u8 = undefined;
    const new_len = try buildClientPacket(conn, .application, 1, payload_buf[0..plen], &new_pkt);
    conn.spaces[2].ack_needed = false;
    try conn.receive(old_pkt[0..old_len], 100);
    try std.testing.expect(conn.spaces[2].ack_needed);
    conn.spaces[2].ack_needed = false;
    try conn.receive(new_pkt[0..new_len], 200);
    try std.testing.expect(conn.spaces[2].ack_needed);
    conn.spaces[2].ack_needed = false;
    var late_pkt: [256]u8 = undefined;
    const late_len = try buildClientPacketWithKeys(conn, .application, 2, payload_buf[0..plen], &old_keys, &late_pkt);
    var late_failed = false;
    conn.receive(late_pkt[0..late_len], 4_000_000_000) catch {
        late_failed = true;
    };
    try std.testing.expect(late_failed);
    try std.testing.expect(!conn.spaces[2].ack_needed);
}

test "reset stream on existing local bidi resets receive and send sides" {
    var env = try TestEnv.init();
    defer env.deinit();
    const conn = try makeEstablished(&env, env.config("server00", "client00", "origcid0"));
    defer conn.deinit();
    try conn.stream_table.streams.append(std.testing.allocator, .{
        .id = 1,
        .bidi = true,
        .local_initiated = true,
        .recv = streams.Reassembler.init(std.testing.allocator),
        .recv_local_limit = 128 * 1024,
        .send_window_limit = 128 * 1024,
    });
    var payload_buf: [256]u8 = undefined;
    var pkt: [512]u8 = undefined;
    var plen = try encodeTestFrames(&payload_buf, &.{.{ .stream = .{ .stream_id = 1, .offset = 0, .data = "ab", .fin = false } }});
    var n = try buildClientPacket(conn, .application, 0, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 10);
    plen = try encodeTestFrames(&payload_buf, &.{.{ .stream = .{ .stream_id = 1, .offset = 4, .data = "cd", .fin = false } }});
    n = try buildClientPacket(conn, .application, 1, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 20);
    const written = try conn.writevStream(1, &.{"xyz"}, false);
    try std.testing.expectEqual(@as(usize, 3), written.written);
    try std.testing.expectEqual(@as(u64, 3), conn.stream_table.send_used);
    const before_credit = conn.stream_table.max_data;
    plen = try encodeTestFrames(&payload_buf, &.{.{ .reset_stream = .{ .stream_id = 1, .error_code = 0x9, .final_size = 6 } }});
    n = try buildClientPacket(conn, .application, 2, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 30);
    try std.testing.expectEqual(State.established, conn.state);
    try std.testing.expectEqual(before_credit + 4, conn.stream_table.max_data);
    try std.testing.expectEqual(@as(u64, 0), conn.stream_table.send_used);
    try std.testing.expectEqual(@as(usize, 0), conn.stream_table.get(1).?.send_buf.items.len);
    try std.testing.expectEqual(@as(?u64, 0x9), conn.stream_table.get(1).?.send_reset_code);
    try std.testing.expectEqual(@as(usize, 1), env.rec.stream_reset_count);
    try std.testing.expectEqual(@as(u64, 1), env.rec.stream_resets[0].id);
    try std.testing.expectEqual(@as(u64, 0x9), env.rec.stream_resets[0].code);
    n = try buildClientPacket(conn, .application, 3, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 40);
    try std.testing.expectEqual(before_credit + 4, conn.stream_table.max_data);
    try std.testing.expectEqual(@as(u64, 0), conn.stream_table.send_used);
    try std.testing.expectEqual(@as(usize, 1), env.rec.stream_reset_count);
    try std.testing.expectError(error.StreamStateError, conn.writevStream(1, &.{"x"}, false));
}

test "reset stream on local uni stream aborts send side once" {
    var env = try TestEnv.init();
    defer env.deinit();
    const conn = try makeEstablished(&env, env.config("server00", "client00", "origcid0"));
    defer conn.deinit();
    const uni = try conn.openUniStream();
    const res = try conn.writevStream(uni, &.{"hello"}, false);
    try std.testing.expectEqual(@as(usize, 5), res.written);
    try std.testing.expectEqual(@as(u64, 5), conn.stream_table.send_used);
    var payload_buf: [64]u8 = undefined;
    const plen = try encodeTestFrames(&payload_buf, &.{.{ .reset_stream = .{ .stream_id = uni, .error_code = 0x7, .final_size = 0 } }});
    var pkt: [512]u8 = undefined;
    var n = try buildClientPacket(conn, .application, 0, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 10);
    try std.testing.expectEqual(State.established, conn.state);
    try std.testing.expectEqual(@as(u64, 0), conn.stream_table.send_used);
    try std.testing.expectEqual(@as(usize, 0), conn.stream_table.get(uni).?.send_buf.items.len);
    try std.testing.expectEqual(@as(?u64, 0x7), conn.stream_table.get(uni).?.send_reset_code);
    try std.testing.expectEqual(@as(usize, 1), env.rec.stream_reset_count);
    try std.testing.expectEqual(uni, env.rec.stream_resets[0].id);
    try std.testing.expectEqual(@as(u64, 0x7), env.rec.stream_resets[0].code);
    n = try buildClientPacket(conn, .application, 1, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 20);
    try std.testing.expectEqual(@as(u64, 0), conn.stream_table.send_used);
    try std.testing.expectEqual(@as(usize, 1), env.rec.stream_reset_count);
    try std.testing.expectError(error.StreamStateError, conn.writevStream(uni, &.{"x"}, false));
}

test "send datagram slots bounded acked and loss requeued" {
    var env = try TestEnv.init();
    defer env.deinit();
    var cfg = env.config("server00", "client00", "origcid0");
    cfg.peer_max_datagram_frame_size = 1200;
    const conn = try makeEstablished(&env, cfg);
    defer conn.deinit();
    var out: [1500]u8 = undefined;
    var plain: [1500]u8 = undefined;
    var pkt: [512]u8 = undefined;
    var payload_buf: [64]u8 = undefined;
    var client_pn: u64 = 0;
    var i: usize = 0;
    while (i < 100) : (i += 1) {
        try conn.sendDatagram("ping");
        const nout = (try conn.flush(&out, 10 + @as(u64, @intCast(i)))).?;
        _ = try openServerPacket(conn, .application, out[0..nout], &plain);
        try std.testing.expectEqual(@as(usize, 1), conn.spaces[2].sent.items.len);
        const plen = try encodeTestFrames(&payload_buf, &.{.{ .ack = .{
            .largest_ack = @intCast(i),
            .ack_delay = 0,
            .first_ack_range = 0,
            .range_count = 0,
            .ecn_counts = null,
            .remaining = &.{},
        } }});
        const n = try buildClientPacket(conn, .application, client_pn, payload_buf[0..plen], &pkt);
        client_pn += 1;
        try conn.receive(pkt[0..n], 200 + @as(u64, @intCast(i)));
        try std.testing.expectEqual(@as(usize, 0), conn.spaces[2].sent.items.len);
        try std.testing.expect(conn.datagrams.items.len <= 1);
        if (conn.datagrams.items.len == 1) try std.testing.expect(conn.datagrams.items[0] == null);
    }
    try conn.sendDatagram("lost");
    _ = (try conn.flush(&out, 500)).?;
    try std.testing.expectEqual(@as(usize, 1), conn.spaces[2].sent.items.len);
    const deadline = conn.pto_deadline.?;
    try conn.handleExpiry(deadline);
    try std.testing.expectEqual(@as(usize, 0), conn.spaces[2].sent.items.len);
    try std.testing.expectEqual(@as(usize, 1), conn.pending_control[2].items.len);
    const nout2 = (try conn.flush(&out, deadline + 1)).?;
    const opened = try openServerPacket(conn, .application, out[0..nout2], &plain);
    try std.testing.expectEqual(@as(u8, 0x30), plain[0]);
    var dpos: usize = 1;
    const dl = try varint.decodeAt(plain[0..], &dpos);
    try std.testing.expectEqual(@as(u64, 4), dl);
    try std.testing.expectEqualStrings("lost", plain[dpos .. dpos + 4]);
    try std.testing.expectEqual(@as(usize, 1), conn.spaces[2].sent.items.len);
    const retransmit_pn = conn.spaces[2].sent.items[0].pn;
    const ack_plen = try encodeTestFrames(&payload_buf, &.{.{ .ack = .{
        .largest_ack = retransmit_pn,
        .ack_delay = 0,
        .first_ack_range = 0,
        .range_count = 0,
        .ecn_counts = null,
        .remaining = &.{},
    } }});
    const n = try buildClientPacket(conn, .application, client_pn, payload_buf[0..ack_plen], &pkt);
    client_pn += 1;
    try conn.receive(pkt[0..n], deadline + 2);
    try std.testing.expectEqual(@as(usize, 0), conn.spaces[2].sent.items.len);
    try std.testing.expectEqual(@as(usize, 0), conn.pending_control[2].items.len);
    try std.testing.expect(conn.datagrams.items[0] == null);
    try std.testing.expect(opened.payload_len >= 6);
    var j: usize = 0;
    while (j < max_datagram_slots) : (j += 1) try conn.sendDatagram("x");
    try std.testing.expectError(error.BufferTooSmall, conn.sendDatagram("overflow"));
}

test "queue control oom surfaces and close drop is tracked" {
    var env = try TestEnv.init();
    defer env.deinit();
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const conn = try Connection.init(failing.allocator(), env.config("server00", "client00", "origcid0"));
    defer {
        failing.fail_index = std.math.maxInt(usize);
        conn.deinit();
    }
    failing.fail_index = failing.alloc_index;
    try std.testing.expectError(error.OutOfMemory, conn.extendMaxOffset(10));
    try std.testing.expectEqual(@as(usize, 0), conn.pending_control[2].items.len);
    try std.testing.expectEqual(@as(u64, 0), conn.control_dropped);
    failing.fail_index = std.math.maxInt(usize);
    try conn.extendMaxOffset(10);
    try std.testing.expectEqual(@as(usize, 1), conn.pending_control[2].items.len);
    failing.fail_index = failing.alloc_index;
    conn.close(100, 0x1, "bye");
    try std.testing.expectEqual(@as(usize, 1), conn.control_dropped);
    var out: [1500]u8 = undefined;
    try std.testing.expectError(error.OutOfMemory, conn.flush(&out, 101));
    try std.testing.expectEqual(State.closing, conn.state);
    failing.fail_index = std.math.maxInt(usize);
    const nout = (try conn.flush(&out, 102)).?;
    try std.testing.expect(nout > 0);
}

test "pto requeue oom surfaces from handle expiry" {
    var env = try TestEnv.init();
    defer env.deinit();
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const conn = try Connection.init(failing.allocator(), env.config("server00", "client00", "origcid0"));
    defer {
        failing.fail_index = std.math.maxInt(usize);
        conn.deinit();
    }
    const rx: [32]u8 = @splat(0x21);
    const tx: [32]u8 = @splat(0x22);
    try conn.installSecret(.handshake, &rx, &tx, .aes_128_gcm_sha256);
    try conn.installSecret(.application, &rx, &tx, .aes_128_gcm_sha256);
    conn.tls.handshake_complete = true;
    try conn.checkHandshakeComplete(0);
    conn.pending_control[2].clearRetainingCapacity();
    conn.spaces[2].ack_needed = false;
    const uni = try conn.openUniStream();
    _ = try conn.writevStream(uni, &.{"hi"}, false);
    var out: [1500]u8 = undefined;
    _ = (try conn.flush(&out, 10)).?;
    try std.testing.expectEqual(@as(usize, 1), conn.spaces[2].sent.items.len);
    failing.fail_index = failing.alloc_index;
    try std.testing.expectError(error.OutOfMemory, conn.handleExpiry(conn.pto_deadline.?));
}

test "timer deadlines saturate and zero idle timeout disables expiry" {
    var env = try TestEnv.init();
    defer env.deinit();
    var cfg = env.config("server00", "client00", "origcid0");
    cfg.idle_timeout_ns = 0;
    cfg.close_timeout_ns = std.math.maxInt(u64);
    const conn = try makeEstablished(&env, cfg);
    defer conn.deinit();
    try std.testing.expect(conn.nextExpiry() == null);
    try conn.handleExpiry(1_000_000);
    try std.testing.expectEqual(State.established, conn.state);
    try std.testing.expect(!conn.expired);
    conn.close(100, 0x1, "bye");
    try std.testing.expectEqual(types.max_varint, conn.nextExpiry().?);
    try conn.handleExpiry(200);
    try std.testing.expectEqual(State.closing, conn.state);
    try conn.handleExpiry(types.max_varint);
    try std.testing.expectEqual(State.draining, conn.state);
    try std.testing.expectEqual(types.max_varint, conn.nextExpiry().?);
    try conn.handleExpiry(types.max_varint);
    try std.testing.expect(conn.expired);
}

test "sent packet tracking is capped evicts oldest and acks remaining" {
    var env = try TestEnv.init();
    defer env.deinit();
    const conn = try makeEstablished(&env, env.config("server00", "client00", "origcid0"));
    defer conn.deinit();
    var payload_buf: [64]u8 = undefined;
    var pkt: [512]u8 = undefined;
    var out: [256]u8 = undefined;
    var i: usize = 0;
    while (i < max_sent_packets + 8) : (i += 1) {
        try conn.queueControl(2, .ping);
        const nout = (try conn.flush(&out, 100 + @as(u64, @intCast(i)))).?;
        try std.testing.expect(nout > 0);
    }
    try std.testing.expectEqual(max_sent_packets, conn.spaces[2].sent.items.len);
    try std.testing.expectEqual(@as(u64, 8), conn.spaces[2].sent.items[0].pn);
    var plen = try encodeTestFrames(&payload_buf, &.{.{ .ack = .{
        .largest_ack = 8,
        .ack_delay = 0,
        .first_ack_range = 0,
        .range_count = 0,
        .ecn_counts = null,
        .remaining = &.{},
    } }});
    var n = try buildClientPacket(conn, .application, 0, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 200);
    try std.testing.expectEqual(max_sent_packets - 1, conn.spaces[2].sent.items.len);
    try std.testing.expectEqual(@as(u64, 9), conn.spaces[2].sent.items[0].pn);
    plen = try encodeTestFrames(&payload_buf, &.{.{ .ack = .{
        .largest_ack = 39,
        .ack_delay = 0,
        .first_ack_range = 30,
        .range_count = 0,
        .ecn_counts = null,
        .remaining = &.{},
    } }});
    n = try buildClientPacket(conn, .application, 1, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 201);
    try std.testing.expectEqual(@as(usize, 0), conn.spaces[2].sent.items.len);
    try std.testing.expect(conn.pto_deadline == null);
    conn.close(300, 0x1, "bye");
    const nout = (try conn.flush(&out, 301)).?;
    var plain: [512]u8 = undefined;
    const opened = try openServerPacket(conn, .application, out[0..nout], &plain);
    try std.testing.expect(opened.payload_len > 0);
}

test "peer stream open respects high max and chunks notifications" {
    var env = try TestEnv.init();
    defer env.deinit();
    var cfg = env.config("server00", "client00", "origcid0");
    cfg.max_streams_bidi = 100;
    const conn = try makeEstablished(&env, cfg);
    defer conn.deinit();
    var payload_buf: [64]u8 = undefined;
    const plen = try encodeTestFrames(&payload_buf, &.{.{ .stream = .{ .stream_id = 99 * 4, .offset = 0, .data = "x", .fin = false } }});
    var pkt: [512]u8 = undefined;
    const n = try buildClientPacket(conn, .application, 0, payload_buf[0..plen], &pkt);
    try conn.receive(pkt[0..n], 10);
    try std.testing.expectEqual(@as(usize, 100), env.rec.open_count);
    try std.testing.expectEqual(@as(u64, 99 * 4), env.rec.opens[99]);
    try std.testing.expectEqual(@as(usize, 100), conn.stream_table.streamCount());
    try std.testing.expectEqual(@as(u64, 100), conn.stream_table.peer_bidi_opened);
    try std.testing.expectEqual(@as(usize, 1), env.rec.stream_data_count);
    try std.testing.expectEqual(@as(u64, 99 * 4), env.rec.last_stream_id);
}

test "closing queues connection close once under packet flood" {
    var env = try TestEnv.init();
    defer env.deinit();
    const conn = try makeEstablished(&env, env.config("server00", "client00", "origcid0"));
    defer conn.deinit();
    var payload_buf: [64]u8 = undefined;
    const plen = try encodeTestFrames(&payload_buf, &.{.{ .ping = {} }});
    var pkt: [512]u8 = undefined;
    conn.close(100, 0x1, "bye");
    try std.testing.expectEqual(@as(usize, 1), conn.pending_control[2].items.len);
    var i: usize = 0;
    while (i < 20) : (i += 1) {
        const n = try buildClientPacket(conn, .application, @intCast(i), payload_buf[0..plen], &pkt);
        try conn.receive(pkt[0..n], 101 + @as(u64, @intCast(i)));
        try std.testing.expectEqual(State.closing, conn.state);
    }
    try std.testing.expectEqual(@as(usize, 1), conn.pending_control[2].items.len);
    var out: [1500]u8 = undefined;
    const nout = (try conn.flush(&out, 150)).?;
    var plain: [1500]u8 = undefined;
    const opened = try openServerPacket(conn, .application, out[0..nout], &plain);
    var pos: usize = 0;
    var close_count: usize = 0;
    while (pos < opened.payload_len) {
        const f = try frame.decode(plain[0..opened.payload_len], &pos);
        switch (f) {
            .connection_close => close_count += 1,
            else => {},
        }
    }
    try std.testing.expectEqual(@as(usize, 1), close_count);
    try std.testing.expectEqual(@as(usize, 0), conn.pending_control[2].items.len);
    i = 20;
    while (i < 40) : (i += 1) {
        const n = try buildClientPacket(conn, .application, @intCast(i), payload_buf[0..plen], &pkt);
        try conn.receive(pkt[0..n], 151 + @as(u64, @intCast(i)));
    }
    try std.testing.expectEqual(@as(usize, 0), conn.pending_control[2].items.len);
    try conn.receive(&.{ 0x40, 0xff }, 200);
    try std.testing.expectEqual(@as(usize, 0), conn.pending_control[2].items.len);
    try std.testing.expect((try conn.flush(&out, 201)) == null);
}
