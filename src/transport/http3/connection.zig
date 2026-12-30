const std = @import("std");
const quic_connection = @import("../quic/connection.zig");
const quic_server = @import("../quic/server.zig");
const quic_streams = @import("../quic/streams.zig");
const varint = @import("../quic/varint.zig");
const frames = @import("frames.zig");
const qpack = @import("qpack.zig");

pub const ALPN = "h3";
pub const MAX_HEADER_BYTES: usize = 8192;
pub const MAX_BODY_LEN: usize = 65535;
pub const MAX_STREAMS: usize = quic_server.MAX_STREAMS_PER_CONN;
pub const MAX_STATE_BYTES_PER_PORT: usize = 150 * 1024 * 1024;

pub const H3_NO_ERROR: u64 = 0x100;
pub const H3_GENERAL_PROTOCOL_ERROR: u64 = 0x101;
pub const H3_INTERNAL_ERROR: u64 = 0x102;
pub const H3_STREAM_CREATION_ERROR: u64 = 0x103;
pub const H3_CLOSED_CRITICAL_STREAM: u64 = 0x104;
pub const H3_FRAME_UNEXPECTED: u64 = 0x105;
pub const H3_FRAME_ERROR: u64 = 0x106;
pub const H3_EXCESSIVE_LOAD: u64 = 0x107;
pub const H3_ID_ERROR: u64 = 0x108;
pub const H3_SETTINGS_ERROR: u64 = 0x109;
pub const H3_MISSING_SETTINGS: u64 = 0x10a;
pub const H3_REQUEST_REJECTED: u64 = 0x10b;
pub const H3_REQUEST_CANCELLED: u64 = 0x10c;
pub const H3_REQUEST_INCOMPLETE: u64 = 0x10d;
pub const H3_MESSAGE_ERROR: u64 = 0x10e;
pub const H3_CONNECT_ERROR: u64 = 0x10f;
pub const H3_VERSION_FALLBACK: u64 = 0x110;
pub const QPACK_DECOMPRESSION_FAILED: u64 = 0x200;
pub const QPACK_ENCODER_STREAM_ERROR: u64 = 0x201;
pub const QPACK_DECODER_STREAM_ERROR: u64 = 0x202;

pub const Error = error{
    OutOfMemory,
    WriteFailed,
    EncodeFailed,
    StreamLimit,
};

pub const Request = struct {
    method: []const u8,
    target: []const u8,
    content_type: ?[]const u8,
    body: []const u8,
    seen_method: bool,
    seen_path: bool,
    duplicate: bool,
    header_too_large: bool,
    payload_too_large: bool,
    content_length_error: bool,
};

pub const Response = struct {
    status: u16 = 200,
    allow: ?[]const u8 = null,
    content_type: ?[]const u8 = null,
    cache_control: ?[]const u8 = null,
    body: []const u8 = &.{},
};

pub const Handler = struct {
    ptr: *anyopaque,
    onRequest: *const fn (*anyopaque, *Connection, u64, *const Request) void,
};

const max_header_block_bytes: usize = MAX_HEADER_BYTES * 4;
const max_response_field_bytes: usize = 512;
const response_reserve: usize = max_response_field_bytes + 24;
pub const RESPONSE_BUFFER_LEN: usize = MAX_BODY_LEN + response_reserve;
const response_buffer_len: usize = RESPONSE_BUFFER_LEN;
const control_payload_cap: usize = 8192;
const recent_credit_slots: usize = 32;

const FrameHeader = struct {
    frame_type: u64,
    length: u64,
};

const HeaderProgress = union(enum) {
    need_more,
    done: FrameHeader,
    invalid,
};

const HeaderStep = struct {
    consumed: usize,
    progress: HeaderProgress,
};

const HeaderReader = struct {
    buf: [16]u8 = undefined,
    len: u8 = 0,

    fn reset(self: *HeaderReader) void {
        self.len = 0;
    }

    fn feed(self: *HeaderReader, input: []const u8) HeaderStep {
        var i: usize = 0;
        while (i < input.len and self.len < self.buf.len) {
            self.buf[self.len] = input[i];
            self.len += 1;
            i += 1;
            var p: usize = 0;
            const frame_type = varint.decodeAt(self.buf[0..self.len], &p) catch |err| {
                if (err == error.Truncated) continue;
                return .{ .consumed = i, .progress = .invalid };
            };
            const length = varint.decodeAt(self.buf[0..self.len], &p) catch |err| {
                if (err == error.Truncated) continue;
                return .{ .consumed = i, .progress = .invalid };
            };
            return .{ .consumed = i, .progress = .{ .done = .{ .frame_type = frame_type, .length = length } } };
        }
        if (self.len >= self.buf.len) return .{ .consumed = i, .progress = .invalid };
        return .{ .consumed = i, .progress = .need_more };
    }
};

const ValueProgress = union(enum) {
    need_more,
    done: u64,
    invalid,
};

const ValueReader = struct {
    buf: [8]u8 = undefined,
    len: u8 = 0,

    fn feed(self: *ValueReader, input: []const u8) struct { consumed: usize, progress: ValueProgress } {
        var i: usize = 0;
        while (i < input.len and self.len < self.buf.len) {
            self.buf[self.len] = input[i];
            self.len += 1;
            i += 1;
            var p: usize = 0;
            const value = varint.decodeAt(self.buf[0..self.len], &p) catch |err| {
                if (err == error.Truncated) continue;
                return .{ .consumed = i, .progress = .invalid };
            };
            return .{ .consumed = i, .progress = .{ .done = value } };
        }
        if (self.len >= self.buf.len) return .{ .consumed = i, .progress = .invalid };
        return .{ .consumed = i, .progress = .need_more };
    }
};

const StreamState = struct {
    id: u64 = 0,
    header_reader: HeaderReader = .{},
    frame_type: u64 = 0,
    frame_remaining: u64 = 0,
    frame_active: bool = false,
    header_block_len: usize = 0,
    header_block_discard: bool = false,
    saw_headers: bool = false,
    saw_data: bool = false,
    fin_received: bool = false,
    method: [8]u8 = undefined,
    method_len: usize = 0,
    target: [2048]u8 = undefined,
    target_len: usize = 0,
    content_type: [64]u8 = undefined,
    content_type_len: usize = 0,
    has_content_type: bool = false,
    has_content_length: bool = false,
    content_length: usize = 0,
    content_length_error: bool = false,
    head_bytes: usize = 0,
    head_too_large: bool = false,
    payload_too_large: bool = false,
    duplicate: bool = false,
    seen_method: bool = false,
    seen_path: bool = false,
    answered: bool = false,
    aborted: bool = false,
    body_buf: ?[]u8 = null,
    body_len: usize = 0,
    respond_now: bool = false,
    response: [response_buffer_len]u8 = undefined,
    response_len: usize = 0,
    response_sent: usize = 0,
    response_ready: bool = false,

    fn isGet(self: *const StreamState) bool {
        return self.method_len == 3 and std.mem.eql(u8, self.method[0..3], "GET");
    }
};

pub const STREAM_STATE_SIZE: usize = @sizeOf(StreamState);
pub const UNI_STREAM_STATE_SIZE: usize = @sizeOf(UniStream);

const UniKind = enum {
    unresolved,
    control,
    qpack_encoder,
    qpack_decoder,
    unknown,
};

const UniStream = struct {
    id: u64 = 0,
    kind: UniKind = .unresolved,
    type_reader: ValueReader = .{},
    header_reader: HeaderReader = .{},
    frame_type: u64 = 0,
    frame_remaining: u64 = 0,
    frame_active: bool = false,
    frame_capture: bool = false,
    payload_overflow: bool = false,
    payload: [control_payload_cap]u8 = undefined,
    payload_len: usize = 0,
};

pub const Connection = struct {
    allocator: std.mem.Allocator,
    quic: *quic_connection.Connection,
    handler: Handler,
    streams: std.AutoHashMapUnmanaged(u64, *StreamState) = .empty,
    uni_streams: std.AutoHashMapUnmanaged(u64, *UniStream) = .empty,
    control_stream: ?u64 = null,
    qpack_encoder_stream: ?u64 = null,
    qpack_decoder_stream: ?u64 = null,
    peer_control_stream: ?u64 = null,
    peer_encoder_stream: ?u64 = null,
    peer_decoder_stream: ?u64 = null,
    settings_received: bool = false,
    control_saw_frame: bool = false,
    goaway_sent: bool = false,
    goaway_received: ?u64 = null,
    connection_error: ?u64 = null,
    last_client_bidi_id: u64 = 0,
    credited_recent: [recent_credit_slots]u64 = @splat(std.math.maxInt(u64)),
    credited_next: usize = 0,

    pub fn init(allocator: std.mem.Allocator, quic: *quic_connection.Connection, handler: Handler) Connection {
        return .{ .allocator = allocator, .quic = quic, .handler = handler };
    }

    pub fn deinit(self: *Connection) void {
        var it = self.streams.valueIterator();
        while (it.next()) |state| self.destroyStreamState(state.*);
        self.streams.deinit(self.allocator);
        var uit = self.uni_streams.valueIterator();
        while (uit.next()) |state| self.allocator.destroy(state.*);
        self.uni_streams.deinit(self.allocator);
        self.streams = .empty;
        self.uni_streams = .empty;
    }

    pub fn connectionError(self: *const Connection) ?u64 {
        return self.connection_error;
    }

    fn failConnection(self: *Connection, code: u64) void {
        if (self.connection_error == null) self.connection_error = code;
    }

    fn writeInitial(self: *Connection, stream_id: u64, bytes: []const u8) Error!void {
        const result = self.quic.writevStream(stream_id, &.{bytes}, false) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.WriteFailed,
        };
        if (result.status != .ok or result.written != bytes.len) return error.WriteFailed;
    }

    pub fn start(self: *Connection) Error!void {
        if (self.control_stream != null) return error.WriteFailed;
        var control_buf: [64]u8 = undefined;
        control_buf[0] = 0x00;
        const settings_len = frames.encode(control_buf[1..], .{ .settings = .{
            .max_field_section_size = MAX_HEADER_BYTES,
            .qpack_max_table_capacity = 0,
            .qpack_blocked_streams = 0,
        } }) catch return error.EncodeFailed;
        const control = self.quic.openUniStream() catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.StreamLimitError => error.StreamLimit,
            else => error.WriteFailed,
        };
        self.control_stream = control;
        try self.writeInitial(control, control_buf[0 .. 1 + settings_len]);
        const encoder = self.quic.openUniStream() catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.StreamLimitError => error.StreamLimit,
            else => error.WriteFailed,
        };
        self.qpack_encoder_stream = encoder;
        try self.writeInitial(encoder, &.{0x02});
        const decoder = self.quic.openUniStream() catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.StreamLimitError => error.StreamLimit,
            else => error.WriteFailed,
        };
        self.qpack_decoder_stream = decoder;
        try self.writeInitial(decoder, &.{0x03});
    }

    pub fn sendGoAway(self: *Connection, last_stream_id: u64) Error!void {
        if (self.connection_error != null) return error.WriteFailed;
        const control = self.control_stream orelse return error.WriteFailed;
        var buf: [32]u8 = undefined;
        const len = frames.encode(&buf, .{ .goaway = last_stream_id }) catch return error.EncodeFailed;
        try self.writeInitial(control, buf[0..len]);
        self.goaway_sent = true;
    }

    pub fn close(self: *Connection, error_code: u64, reason: []const u8) void {
        self.quic.closeApplication(self.quic.now, error_code, reason);
    }

    fn creditStream(self: *Connection, stream_id: u64, amount: usize) void {
        if (amount == 0) return;
        self.quic.extendMaxStreamOffset(stream_id, @intCast(amount)) catch {
            self.failConnection(H3_INTERNAL_ERROR);
            return;
        };
        self.quic.extendMaxOffset(@intCast(amount)) catch {
            self.failConnection(H3_INTERNAL_ERROR);
        };
    }

    fn creditBidiStream(self: *Connection, stream_id: u64) void {
        for (self.credited_recent) |seen| {
            if (seen == stream_id) return;
        }
        self.quic.extendMaxStreamsBidi(1) catch {
            self.failConnection(H3_INTERNAL_ERROR);
            return;
        };
        self.credited_recent[self.credited_next] = stream_id;
        self.credited_next = (self.credited_next + 1) % recent_credit_slots;
    }

    fn creditUniStream(self: *Connection, stream_id: u64) void {
        for (self.credited_recent) |seen| {
            if (seen == stream_id) return;
        }
        self.quic.extendMaxStreamsUni(1) catch {
            self.failConnection(H3_INTERNAL_ERROR);
            return;
        };
        self.credited_recent[self.credited_next] = stream_id;
        self.credited_next = (self.credited_next + 1) % recent_credit_slots;
    }

    pub fn onStreamData(self: *Connection, stream_id: u64, bytes: []const u8, fin: bool) void {
        if (self.connection_error != null) return;
        const category = stream_id & 0x3;
        switch (category) {
            0x0 => self.onRequestData(stream_id, bytes, fin),
            0x2 => self.onUniData(stream_id, bytes, fin),
            else => self.failConnection(H3_GENERAL_PROTOCOL_ERROR),
        }
    }

    fn onRequestData(self: *Connection, stream_id: u64, bytes: []const u8, fin: bool) void {
        if (self.streams.get(stream_id)) |state| {
            if (state.aborted) return;
            self.feedRequest(state, bytes, fin);
            return;
        }
        if (self.quic.stream_table.get(stream_id)) |stream| {
            if (stream.stop_sending_received) return;
        }
        if (self.streams.count() >= MAX_STREAMS) {
            self.failConnection(H3_EXCESSIVE_LOAD);
            return;
        }
        if (stream_id > self.last_client_bidi_id) self.last_client_bidi_id = stream_id;
        const state = self.allocator.create(StreamState) catch {
            self.failConnection(H3_INTERNAL_ERROR);
            return;
        };
        state.* = .{ .id = stream_id };
        self.streams.put(self.allocator, stream_id, state) catch {
            self.allocator.destroy(state);
            self.failConnection(H3_INTERNAL_ERROR);
            return;
        };
        self.feedRequest(state, bytes, fin);
    }

    fn queueReset(self: *Connection, stream_id: u64, code: u64) void {
        if (self.quic.pending.entries.items.len < quic_connection.PendingQueue.max_entries) {
            self.quic.pending.resetStream(stream_id, code);
        } else {
            _ = self.quic.writevStream(stream_id, &.{}, true) catch {};
        }
    }

    fn destroyStreamState(self: *Connection, state: *StreamState) void {
        self.releaseBody(state);
        self.allocator.destroy(state);
    }

    fn releaseBody(self: *Connection, state: *StreamState) void {
        if (state.body_buf) |buf| {
            self.allocator.free(buf);
            state.body_buf = null;
        }
    }

    fn failStream(self: *Connection, state: *StreamState, code: u64) void {
        if (state.aborted) return;
        state.aborted = true;
        state.respond_now = false;
        state.response_ready = false;
        self.releaseBody(state);
        self.queueReset(state.id, code);
    }

    fn feedRequest(self: *Connection, state: *StreamState, bytes: []const u8, fin: bool) void {
        if (state.aborted) return;
        var pos: usize = 0;
        while (pos < bytes.len) {
            if (!state.frame_active) {
                const step = state.header_reader.feed(bytes[pos..]);
                pos += step.consumed;
                switch (step.progress) {
                    .need_more => break,
                    .invalid => {
                        self.failStream(state, H3_FRAME_ERROR);
                        return;
                    },
                    .done => |header| {
                        state.header_reader.reset();
                        state.frame_type = header.frame_type;
                        state.frame_remaining = header.length;
                        state.frame_active = true;
                        if (!self.beginRequestFrame(state, header)) return;
                        if (state.frame_remaining == 0) {
                            state.frame_active = false;
                            self.finishRequestFrame(state);
                            if (state.aborted or self.connection_error != null) return;
                        }
                    },
                }
                continue;
            }
            const available = bytes.len - pos;
            const take_value = @min(state.frame_remaining, @as(u64, @intCast(available)));
            const take: usize = @intCast(take_value);
            const accepted = self.processRequestPayload(state, bytes[pos .. pos + take]);
            if (self.connection_error != null) return;
            if (accepted > 0) {
                self.creditStream(state.id, accepted);
                if (self.connection_error != null) return;
            }
            pos += take;
            state.frame_remaining -= take_value;
            if (state.frame_remaining == 0) {
                state.frame_active = false;
                self.finishRequestFrame(state);
                if (state.aborted or self.connection_error != null) return;
            }
            if (take == 0) break;
        }
        if (state.aborted or self.connection_error != null) return;
        if (fin) self.finishRequestStream(state);
        if (state.aborted or self.connection_error != null) return;
        self.pumpAnswer(state);
    }

    fn beginRequestFrame(self: *Connection, state: *StreamState, header: FrameHeader) bool {
        switch (header.frame_type) {
            frames.HEADERS => {
                if (state.saw_headers) {
                    self.failStream(state, H3_MESSAGE_ERROR);
                    return false;
                }
                state.header_block_len = 0;
                state.header_block_discard = header.length > max_header_block_bytes;
            },
            frames.DATA => {
                if (!state.saw_headers) {
                    self.failConnection(H3_FRAME_UNEXPECTED);
                    return false;
                }
                state.saw_data = true;
            },
            frames.CANCEL_PUSH,
            frames.SETTINGS,
            frames.PUSH_PROMISE,
            frames.GOAWAY,
            frames.MAX_PUSH_ID,
            => {
                self.failConnection(H3_FRAME_UNEXPECTED);
                return false;
            },
            else => {},
        }
        return true;
    }

    fn processRequestPayload(self: *Connection, state: *StreamState, chunk: []const u8) usize {
        if (state.aborted or self.connection_error != null) return 0;
        switch (state.frame_type) {
            frames.HEADERS => {
                if (state.answered or state.payload_too_large or state.header_block_discard or state.head_too_large or chunk.len == 0) return 0;
                if (state.header_block_len > max_header_block_bytes or chunk.len > max_header_block_bytes - state.header_block_len) {
                    state.header_block_discard = true;
                    state.header_block_len = 0;
                    return 0;
                }
                @memcpy(state.response[state.header_block_len .. state.header_block_len + chunk.len], chunk);
                state.header_block_len += chunk.len;
                return chunk.len;
            },
            frames.DATA => {
                if (state.answered or state.payload_too_large or state.header_block_discard or state.head_too_large or state.content_length_error or chunk.len == 0) return 0;
                if (state.body_buf == null) {
                    state.body_buf = self.allocator.alloc(u8, MAX_BODY_LEN) catch {
                        self.failConnection(H3_INTERNAL_ERROR);
                        return 0;
                    };
                }
                const body = state.body_buf.?;
                if (state.body_len > MAX_BODY_LEN or chunk.len > MAX_BODY_LEN - state.body_len) {
                    const room = MAX_BODY_LEN - state.body_len;
                    @memcpy(body[state.body_len .. state.body_len + room], chunk[0..room]);
                    state.body_len = MAX_BODY_LEN;
                    state.payload_too_large = true;
                    state.respond_now = true;
                    return room;
                }
                if (state.has_content_length and !state.content_length_error) {
                    if (state.body_len >= state.content_length) {
                        state.content_length_error = true;
                        state.respond_now = true;
                        return 0;
                    }
                    const room = state.content_length - state.body_len;
                    if (chunk.len > room) {
                        @memcpy(body[state.body_len .. state.body_len + room], chunk[0..room]);
                        state.body_len += room;
                        state.content_length_error = true;
                        state.respond_now = true;
                        return room;
                    }
                }
                @memcpy(body[state.body_len .. state.body_len + chunk.len], chunk);
                state.body_len += chunk.len;
                return chunk.len;
            },
            else => return 0,
        }
    }

    fn finishRequestFrame(self: *Connection, state: *StreamState) void {
        if (state.aborted or self.connection_error != null) return;
        if (state.frame_type != frames.HEADERS) return;
        if (state.header_block_discard) {
            state.header_block_len = 0;
            state.head_too_large = true;
            state.saw_headers = true;
            state.respond_now = true;
            return;
        }
        const len = state.header_block_len;
        state.header_block_len = 0;
        self.decodeRequestHeaders(state, state.response[0..len]);
        if (state.aborted or self.connection_error != null) return;
        state.saw_headers = true;
        if (state.head_too_large or state.payload_too_large or state.content_length_error or (state.isGet() and !state.has_content_length)) state.respond_now = true;
    }

    fn decodeRequestHeaders(self: *Connection, state: *StreamState, block: []const u8) void {
        if (block.len == 0) {
            self.failStream(state, H3_MESSAGE_ERROR);
            return;
        }
        var pos: usize = 0;
        const required_insert_count = qpack.decodePrefixedInt(block, &pos, 8) catch {
            self.failStream(state, H3_MESSAGE_ERROR);
            return;
        };
        if (required_insert_count != 0) {
            self.failConnection(QPACK_DECOMPRESSION_FAILED);
            return;
        }
        if (pos >= block.len) {
            self.failStream(state, H3_MESSAGE_ERROR);
            return;
        }
        if ((block[pos] & 0x80) != 0) {
            self.failConnection(QPACK_DECOMPRESSION_FAILED);
            return;
        }
        var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        defer arena.deinit();
        const headers = qpack.decodeFieldSection(arena.allocator(), block, MAX_HEADER_BYTES) catch |err| {
            switch (err) {
                error.InvalidFrame, error.Truncated => self.failStream(state, H3_MESSAGE_ERROR),
                error.DecodedSizeTooLarge => state.head_too_large = true,
                error.DynamicReference => self.failConnection(QPACK_DECOMPRESSION_FAILED),
                else => self.failConnection(H3_INTERNAL_ERROR),
            }
            return;
        };
        for (headers) |header| {
            const field_bytes = header.name.len + header.value.len + 2;
            if (state.head_bytes > MAX_HEADER_BYTES or field_bytes > MAX_HEADER_BYTES - state.head_bytes) {
                state.head_too_large = true;
                break;
            }
            state.head_bytes += field_bytes;
            if (std.mem.eql(u8, header.name, ":method")) {
                if (state.seen_method) state.duplicate = true;
                state.seen_method = true;
                const take = @min(header.value.len, state.method.len);
                @memcpy(state.method[0..take], header.value[0..take]);
                state.method_len = take;
            } else if (std.mem.eql(u8, header.name, ":path")) {
                if (state.seen_path) state.duplicate = true;
                state.seen_path = true;
                const take = @min(header.value.len, state.target.len);
                @memcpy(state.target[0..take], header.value[0..take]);
                state.target_len = take;
                if (take != header.value.len) state.head_too_large = true;
            } else if (header.name.len == 12 and std.ascii.eqlIgnoreCase(header.name, "content-type")) {
                if (state.has_content_type) state.duplicate = true;
                state.has_content_type = true;
                const take = @min(header.value.len, state.content_type.len);
                @memcpy(state.content_type[0..take], header.value[0..take]);
                state.content_type_len = take;
                if (take != header.value.len) state.head_too_large = true;
            } else if (header.name.len == 14 and std.ascii.eqlIgnoreCase(header.name, "content-length")) {
                if (state.has_content_length) {
                    state.content_length_error = true;
                } else {
                    state.has_content_length = true;
                    var digits = header.value.len > 0;
                    for (header.value) |ch| {
                        if (ch < '0' or ch > '9') {
                            digits = false;
                            break;
                        }
                    }
                    if (!digits) {
                        state.content_length_error = true;
                    } else if (std.fmt.parseInt(usize, header.value, 10)) |parsed| {
                        if (parsed > MAX_BODY_LEN) {
                            state.payload_too_large = true;
                            state.content_length = MAX_BODY_LEN + 1;
                        } else {
                            state.content_length = parsed;
                        }
                    } else |_| {
                        state.content_length_error = true;
                    }
                }
            }
        }
    }

    fn finishRequestStream(self: *Connection, state: *StreamState) void {
        if (state.fin_received) return;
        if (state.frame_active or state.header_reader.len != 0) {
            self.failStream(state, H3_FRAME_ERROR);
            return;
        }
        if (!state.saw_headers) {
            self.failStream(state, H3_REQUEST_INCOMPLETE);
            return;
        }
        state.fin_received = true;
        if (!state.content_length_error and state.has_content_length and !state.payload_too_large and state.body_len != state.content_length) {
            state.content_length_error = true;
        }
        state.respond_now = true;
    }

    fn pumpAnswer(self: *Connection, state: *StreamState) void {
        if (!state.respond_now or state.answered or state.aborted or self.connection_error != null) return;
        state.respond_now = false;
        const request = Request{
            .method = state.method[0..state.method_len],
            .target = state.target[0..state.target_len],
            .content_type = if (state.has_content_type) state.content_type[0..state.content_type_len] else null,
            .body = if (state.body_buf) |buf| buf[0..state.body_len] else &.{},
            .seen_method = state.seen_method,
            .seen_path = state.seen_path,
            .duplicate = state.duplicate,
            .header_too_large = state.head_too_large,
            .payload_too_large = state.payload_too_large,
            .content_length_error = state.content_length_error,
        };
        self.handler.onRequest(self.handler.ptr, self, state.id, &request);
        self.releaseBody(state);
        if (self.connection_error != null) return;
        if (!state.answered and !state.aborted) self.respond(state.id, .{ .status = 500 });
    }

    fn encodeResponseInto(out: []u8, response: Response) ?usize {
        var status_buf: [8]u8 = undefined;
        const status_text = std.fmt.bufPrint(&status_buf, "{d}", .{response.status}) catch return null;
        var headers: [4]qpack.Header = undefined;
        var count: usize = 0;
        headers[count] = .{ .name = ":status", .value = status_text };
        count += 1;
        if (response.allow) |value| {
            headers[count] = .{ .name = "allow", .value = value };
            count += 1;
        }
        if (response.content_type) |value| {
            headers[count] = .{ .name = "content-type", .value = value };
            count += 1;
        }
        if (response.cache_control) |value| {
            headers[count] = .{ .name = "cache-control", .value = value };
            count += 1;
        }
        var field_buf: [max_response_field_bytes]u8 = undefined;
        const field_len = qpack.encodeFieldSection(&field_buf, headers[0..count]) catch return null;
        var head_buf: [max_response_field_bytes + 16]u8 = undefined;
        const head_len = frames.encode(&head_buf, .{ .headers = field_buf[0..field_len] }) catch return null;
        if (head_len > out.len) return null;
        @memcpy(out[0..head_len], head_buf[0..head_len]);
        const take = @min(response.body.len, MAX_BODY_LEN);
        if (take == 0) return head_len;
        const data = response.body[0..take];
        const data_len = frames.encodedLen(.{ .data = data }) catch return null;
        if (data_len > out.len - head_len) return null;
        const written = frames.encode(out[head_len..], .{ .data = data }) catch return null;
        return head_len + written;
    }

    pub fn respond(self: *Connection, stream_id: u64, response: Response) void {
        const state = self.streams.get(stream_id) orelse return;
        if (state.answered or state.aborted) return;
        const len = encodeResponseInto(&state.response, response) orelse blk: {
            const fallback = encodeResponseInto(&state.response, .{ .status = 500 }) orelse {
                self.failConnection(H3_INTERNAL_ERROR);
                return;
            };
            break :blk fallback;
        };
        state.answered = true;
        state.respond_now = false;
        state.response_len = len;
        state.response_sent = 0;
        state.response_ready = true;
    }

    fn flushState(self: *Connection, state: *StreamState) void {
        if (state.aborted or !state.response_ready) return;
        if (state.response_sent >= state.response_len) {
            state.response_ready = false;
            return;
        }
        const remaining = state.response[state.response_sent..state.response_len];
        const result = self.quic.writevStream(state.id, &.{remaining}, true) catch |err| switch (err) {
            error.OutOfMemory => {
                self.failConnection(H3_INTERNAL_ERROR);
                return;
            },
            else => {
                state.response_ready = false;
                state.aborted = true;
                return;
            },
        };
        state.response_sent += result.written;
        if (state.response_sent >= state.response_len) state.response_ready = false;
    }

    pub fn flush(self: *Connection) void {
        if (self.connection_error != null) return;
        var it = self.streams.valueIterator();
        while (it.next()) |state| {
            flushState(self, state.*);
            if (self.connection_error != null) return;
        }
    }

    fn onUniData(self: *Connection, stream_id: u64, bytes: []const u8, fin: bool) void {
        var state: *UniStream = undefined;
        if (self.uni_streams.get(stream_id)) |existing| {
            state = existing;
        } else {
            if (self.uni_streams.count() >= MAX_STREAMS) {
                self.failConnection(H3_EXCESSIVE_LOAD);
                return;
            }
            state = self.allocator.create(UniStream) catch {
                self.failConnection(H3_INTERNAL_ERROR);
                return;
            };
            state.* = .{ .id = stream_id };
            self.uni_streams.put(self.allocator, stream_id, state) catch {
                self.allocator.destroy(state);
                self.failConnection(H3_INTERNAL_ERROR);
                return;
            };
        }
        self.feedUni(state, bytes, fin);
    }

    fn bindUni(self: *Connection, state: *UniStream, stream_type: u64) void {
        switch (stream_type) {
            0x00 => {
                if (self.peer_control_stream != null) {
                    self.failConnection(H3_STREAM_CREATION_ERROR);
                    return;
                }
                self.peer_control_stream = state.id;
                state.kind = .control;
            },
            0x01 => self.failConnection(H3_STREAM_CREATION_ERROR),
            0x02 => {
                if (self.peer_encoder_stream != null) {
                    self.failConnection(H3_STREAM_CREATION_ERROR);
                    return;
                }
                self.peer_encoder_stream = state.id;
                state.kind = .qpack_encoder;
            },
            0x03 => {
                if (self.peer_decoder_stream != null) {
                    self.failConnection(H3_STREAM_CREATION_ERROR);
                    return;
                }
                self.peer_decoder_stream = state.id;
                state.kind = .qpack_decoder;
            },
            else => state.kind = .unknown,
        }
    }

    fn feedUni(self: *Connection, state: *UniStream, bytes: []const u8, fin: bool) void {
        if (self.connection_error != null) return;
        var pos: usize = 0;
        if (state.kind == .unresolved) {
            const step = state.type_reader.feed(bytes);
            pos += step.consumed;
            switch (step.progress) {
                .need_more => {
                    if (fin) self.failConnection(H3_STREAM_CREATION_ERROR);
                    return;
                },
                .invalid => {
                    self.failConnection(H3_FRAME_ERROR);
                    return;
                },
                .done => |stream_type| self.bindUni(state, stream_type),
            }
            if (self.connection_error != null) return;
        }
        switch (state.kind) {
            .unresolved => return,
            .unknown => {
                self.creditStream(state.id, bytes.len);
                return;
            },
            .qpack_encoder => {
                for (bytes[pos..]) |byte| {
                    if (byte != 0x20) {
                        self.failConnection(QPACK_ENCODER_STREAM_ERROR);
                        return;
                    }
                }
                self.creditStream(state.id, bytes.len);
                if (self.connection_error != null) return;
                if (fin) self.failConnection(H3_CLOSED_CRITICAL_STREAM);
                return;
            },
            .qpack_decoder => {
                if (pos < bytes.len) {
                    self.failConnection(QPACK_DECODER_STREAM_ERROR);
                    return;
                }
                if (fin) self.failConnection(H3_CLOSED_CRITICAL_STREAM);
                return;
            },
            .control => {
                while (pos < bytes.len) {
                    if (!state.frame_active) {
                        const step = state.header_reader.feed(bytes[pos..]);
                        pos += step.consumed;
                        switch (step.progress) {
                            .need_more => break,
                            .invalid => {
                                self.failConnection(H3_FRAME_ERROR);
                                return;
                            },
                            .done => |header| {
                                state.header_reader.reset();
                                state.frame_type = header.frame_type;
                                state.frame_remaining = header.length;
                                state.frame_active = true;
                                if (!self.beginControlFrame(state, header)) return;
                                if (state.frame_remaining == 0) {
                                    state.frame_active = false;
                                    self.finishControlFrame(state);
                                    if (self.connection_error != null) return;
                                }
                            },
                        }
                        continue;
                    }
                    const available = bytes.len - pos;
                    const take_value = @min(state.frame_remaining, @as(u64, @intCast(available)));
                    const take: usize = @intCast(take_value);
                    if (take > 0) _ = self.processControlPayload(state, bytes[pos .. pos + take]);
                    pos += take;
                    state.frame_remaining -= take_value;
                    if (state.frame_remaining == 0) {
                        state.frame_active = false;
                        self.finishControlFrame(state);
                        if (self.connection_error != null) return;
                    }
                    if (take == 0) break;
                }
                if (self.connection_error != null) return;
                self.creditStream(state.id, bytes.len);
                if (self.connection_error != null) return;
                if (fin) self.failConnection(if (!self.settings_received) H3_MISSING_SETTINGS else H3_CLOSED_CRITICAL_STREAM);
                return;
            },
        }
    }

    fn beginControlFrame(self: *Connection, state: *UniStream, header: FrameHeader) bool {
        if (!self.control_saw_frame) {
            if (header.frame_type != frames.SETTINGS) {
                self.failConnection(H3_MISSING_SETTINGS);
                return false;
            }
            self.control_saw_frame = true;
        } else if (header.frame_type == frames.SETTINGS) {
            self.failConnection(H3_FRAME_UNEXPECTED);
            return false;
        }
        switch (header.frame_type) {
            frames.SETTINGS, frames.GOAWAY, frames.CANCEL_PUSH, frames.MAX_PUSH_ID => {
                state.frame_capture = header.length <= control_payload_cap;
                state.payload_overflow = !state.frame_capture;
                state.payload_len = 0;
            },
            frames.DATA, frames.HEADERS, frames.PUSH_PROMISE => {
                self.failConnection(H3_FRAME_UNEXPECTED);
                return false;
            },
            else => {
                state.frame_capture = false;
                state.payload_overflow = false;
                state.payload_len = 0;
            },
        }
        return true;
    }

    fn processControlPayload(self: *Connection, state: *UniStream, chunk: []const u8) usize {
        _ = self;
        if (!state.frame_capture or state.payload_overflow or chunk.len == 0) return 0;
        if (state.payload_len > control_payload_cap or chunk.len > control_payload_cap - state.payload_len) {
            state.payload_overflow = true;
            state.payload_len = 0;
            return 0;
        }
        @memcpy(state.payload[state.payload_len .. state.payload_len + chunk.len], chunk);
        state.payload_len += chunk.len;
        return chunk.len;
    }

    fn finishControlFrame(self: *Connection, state: *UniStream) void {
        if (state.payload_overflow) {
            self.failConnection(if (state.frame_type == frames.SETTINGS) H3_SETTINGS_ERROR else H3_FRAME_ERROR);
            state.payload_overflow = false;
            state.frame_capture = false;
            state.payload_len = 0;
            return;
        }
        if (!state.frame_capture) {
            state.payload_len = 0;
            return;
        }
        var frame_buf: [16 + control_payload_cap]u8 = undefined;
        var p: usize = 0;
        p += varint.encode(frame_buf[p..], state.frame_type) catch {
            self.failConnection(H3_FRAME_ERROR);
            return;
        };
        p += varint.encode(frame_buf[p..], state.payload_len) catch {
            self.failConnection(H3_FRAME_ERROR);
            return;
        };
        @memcpy(frame_buf[p .. p + state.payload_len], state.payload[0..state.payload_len]);
        p += state.payload_len;
        var pos: usize = 0;
        const decoded = frames.decode(frame_buf[0..p], &pos) catch {
            self.failConnection(if (state.frame_type == frames.SETTINGS) H3_SETTINGS_ERROR else H3_FRAME_ERROR);
            state.frame_capture = false;
            state.payload_len = 0;
            return;
        };
        switch (decoded) {
            .settings => {
                if (self.settings_received) {
                    self.failConnection(H3_FRAME_UNEXPECTED);
                } else {
                    self.settings_received = true;
                }
            },
            .goaway => |last_stream_id| self.goaway_received = last_stream_id,
            .cancel_push, .max_push_id => {},
            else => self.failConnection(H3_FRAME_UNEXPECTED),
        }
        state.frame_capture = false;
        state.payload_len = 0;
    }

    pub fn onStreamReset(self: *Connection, stream_id: u64, error_code: u64) void {
        if (self.connection_error != null) return;
        _ = error_code;
        if (self.isPeerCritical(stream_id)) {
            self.failConnection(H3_CLOSED_CRITICAL_STREAM);
            return;
        }
        if ((stream_id & 0x3) == 0x0) {
            if (self.streams.get(stream_id)) |state| {
                state.aborted = true;
                state.respond_now = false;
                state.response_ready = false;
                self.releaseBody(state);
            }
            self.queueReset(stream_id, H3_REQUEST_CANCELLED);
        } else if ((stream_id & 0x3) == 0x2) {
            if (self.uni_streams.fetchRemove(stream_id)) |kv| self.allocator.destroy(kv.value);
        }
    }

    pub fn onStopSending(self: *Connection, stream_id: u64, error_code: u64) void {
        if (self.connection_error != null) return;
        _ = error_code;
        if (self.isLocalCritical(stream_id)) {
            self.failConnection(H3_CLOSED_CRITICAL_STREAM);
            return;
        }
        if (self.streams.get(stream_id)) |state| {
            state.aborted = true;
            state.respond_now = false;
            state.response_ready = false;
            self.releaseBody(state);
        }
    }

    fn isPeerCritical(self: *const Connection, stream_id: u64) bool {
        if (self.peer_control_stream) |id| if (id == stream_id) return true;
        if (self.peer_encoder_stream) |id| if (id == stream_id) return true;
        if (self.peer_decoder_stream) |id| if (id == stream_id) return true;
        return false;
    }

    fn isLocalCritical(self: *const Connection, stream_id: u64) bool {
        if (self.control_stream) |id| if (id == stream_id) return true;
        if (self.qpack_encoder_stream) |id| if (id == stream_id) return true;
        if (self.qpack_decoder_stream) |id| if (id == stream_id) return true;
        return false;
    }

    pub fn onStreamClose(self: *Connection, stream_id: u64) void {
        if (self.isLocalCritical(stream_id)) self.failConnection(H3_CLOSED_CRITICAL_STREAM);
        if (self.streams.fetchRemove(stream_id)) |kv| self.destroyStreamState(kv.value);
        if (self.uni_streams.fetchRemove(stream_id)) |kv| self.allocator.destroy(kv.value);
        if (self.connection_error != null) return;
        if ((stream_id & 0x3) == 0x0) self.creditBidiStream(stream_id);
        if ((stream_id & 0x3) == 0x2) self.creditUniStream(stream_id);
    }
};

const NoopHandler = struct {
    fn onRequest(_: *anyopaque, _: *Connection, _: u64, _: *const Request) void {}
};

const TestCapture = struct {
    requests: usize = 0,
    method: [16]u8 = undefined,
    method_len: usize = 0,
    target: [256]u8 = undefined,
    target_len: usize = 0,
    content_type: [64]u8 = undefined,
    content_type_len: usize = 0,
    has_content_type: bool = false,
    body: [256]u8 = undefined,
    body_len: usize = 0,
    header_too_large: bool = false,
    payload_too_large: bool = false,
    content_length_error: bool = false,
    respond_body: []const u8 = "",
    respond_content_type: ?[]const u8 = null,
    respond_cache_control: ?[]const u8 = null,

    fn onRequest(ctx: *anyopaque, h3: *Connection, stream_id: u64, req: *const Request) void {
        const self: *TestCapture = @ptrCast(@alignCast(ctx));
        self.requests += 1;
        self.method_len = @min(req.method.len, self.method.len);
        @memcpy(self.method[0..self.method_len], req.method[0..self.method_len]);
        self.target_len = @min(req.target.len, self.target.len);
        @memcpy(self.target[0..self.target_len], req.target[0..self.target_len]);
        if (req.content_type) |ct| {
            self.has_content_type = true;
            self.content_type_len = @min(ct.len, self.content_type.len);
            @memcpy(self.content_type[0..self.content_type_len], ct[0..self.content_type_len]);
        }
        self.body_len = @min(req.body.len, self.body.len);
        @memcpy(self.body[0..self.body_len], req.body[0..self.body_len]);
        self.header_too_large = req.header_too_large;
        self.payload_too_large = req.payload_too_large;
        self.content_length_error = req.content_length_error;
        const status: u16 = if (req.header_too_large) 431 else if (req.payload_too_large) 413 else if (req.content_length_error) 400 else 200;
        h3.respond(stream_id, .{
            .status = status,
            .content_type = self.respond_content_type,
            .cache_control = self.respond_cache_control,
            .body = self.respond_body,
        });
    }
};

var dummy_ctx: u8 = 0;

fn dummyOnStream(_: *anyopaque, _: *quic_connection.Connection, _: quic_connection.StreamEvent) void {}

fn makeTestConn(allocator: std.mem.Allocator) !*quic_connection.Connection {
    const conn = try allocator.create(quic_connection.Connection);
    conn.* = .{
        .allocator = allocator,
        .handler = .{ .ptr = &dummy_ctx, .onStream = &dummyOnStream },
        .stream_table = quic_streams.StreamTable.init(allocator, .{
            .is_server = true,
            .max_streams_bidi = MAX_STREAMS,
            .max_streams_uni = MAX_STREAMS,
            .peer_max_streams_bidi = MAX_STREAMS,
            .peer_max_streams_uni = MAX_STREAMS,
            .max_data = 1024 * 1024,
            .peer_max_data = 1024 * 1024,
            .max_stream_data_bidi_local = 128 * 1024,
            .max_stream_data_bidi_remote = 128 * 1024,
            .max_stream_data_uni = 16 * 1024,
            .peer_max_stream_data_bidi_local = 256 * 1024,
            .peer_max_stream_data_bidi_remote = 256 * 1024,
            .peer_max_stream_data_uni = 64 * 1024,
            .send_queue_limit = 1024 * 1024,
        }),
    };
    conn.pending.allocator = allocator;
    return conn;
}

fn destroyTestConn(conn: *quic_connection.Connection) void {
    conn.pending.deinit();
    for (&conn.pending_control) |*queue| queue.deinit(conn.allocator);
    conn.stream_table.deinit();
    conn.allocator.destroy(conn);
}

fn buildHeaders(out: []u8, headers: []const qpack.Header) usize {
    var field_buf: [32768]u8 = undefined;
    const field_len = qpack.encodeFieldSection(&field_buf, headers) catch unreachable;
    return frames.encode(out, .{ .headers = field_buf[0..field_len] }) catch unreachable;
}

fn sendPeerSettings(h3: *Connection) void {
    if (h3.settings_received) return;
    _ = h3.quic.stream_table.openPeerUpTo(2) catch unreachable;
    var buf: [128]u8 = undefined;
    buf[0] = 0x00;
    const len = frames.encode(buf[1..], .{ .settings = .{
        .max_field_section_size = MAX_HEADER_BYTES,
        .qpack_max_table_capacity = 0,
        .qpack_blocked_streams = 0,
    } }) catch unreachable;
    h3.onStreamData(2, buf[0 .. 1 + len], false);
}

fn feedRequest(h3: *Connection, stream_id: u64, headers: []const qpack.Header, body: ?[]const u8, fin: bool) void {
    sendPeerSettings(h3);
    _ = h3.quic.stream_table.openPeerUpTo(stream_id) catch unreachable;
    var head_buf: [32768]u8 = undefined;
    const head_len = buildHeaders(&head_buf, headers);
    if (body) |payload| {
        var data_header: [8]u8 = undefined;
        var p: usize = 0;
        p += varint.encode(data_header[p..], frames.DATA) catch unreachable;
        p += varint.encode(data_header[p..], payload.len) catch unreachable;
        var all = std.ArrayList(u8).empty;
        defer all.deinit(std.testing.allocator);
        all.appendSlice(std.testing.allocator, head_buf[0..head_len]) catch unreachable;
        all.appendSlice(std.testing.allocator, data_header[0..p]) catch unreachable;
        all.appendSlice(std.testing.allocator, payload) catch unreachable;
        h3.onStreamData(stream_id, all.items, fin);
    } else {
        h3.onStreamData(stream_id, head_buf[0..head_len], fin);
    }
}

const DecodedResponse = struct {
    status: [16]u8 = undefined,
    status_len: usize = 0,
    content_type: [64]u8 = undefined,
    content_type_len: usize = 0,
    cache_control: [64]u8 = undefined,
    cache_control_len: usize = 0,
    body: [256]u8 = undefined,
    body_len: usize = 0,
};

fn decodeResponse(bytes: []const u8) DecodedResponse {
    var result = DecodedResponse{};
    var pos: usize = 0;
    var saw_headers = false;
    while (pos < bytes.len) {
        const frame = frames.decode(bytes, &pos) catch unreachable;
        switch (frame) {
            .headers => |block| {
                var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
                defer arena.deinit();
                const headers = qpack.decodeFieldSection(arena.allocator(), block, 4096) catch unreachable;
                for (headers) |header| {
                    if (std.mem.eql(u8, header.name, ":status")) {
                        result.status_len = @min(header.value.len, result.status.len);
                        @memcpy(result.status[0..result.status_len], header.value[0..result.status_len]);
                    } else if (std.mem.eql(u8, header.name, "content-type")) {
                        result.content_type_len = @min(header.value.len, result.content_type.len);
                        @memcpy(result.content_type[0..result.content_type_len], header.value[0..result.content_type_len]);
                    } else if (std.mem.eql(u8, header.name, "cache-control")) {
                        result.cache_control_len = @min(header.value.len, result.cache_control.len);
                        @memcpy(result.cache_control[0..result.cache_control_len], header.value[0..result.cache_control_len]);
                    }
                }
                saw_headers = true;
            },
            .data => |payload| {
                if (saw_headers) {
                    result.body_len = @min(payload.len, result.body.len);
                    @memcpy(result.body[0..result.body_len], payload[0..result.body_len]);
                }
            },
            else => unreachable,
        }
    }
    return result;
}

test "http3 start opens control and qpack streams with settings" {
    const allocator = std.testing.allocator;
    const conn = try makeTestConn(allocator);
    defer destroyTestConn(conn);
    var noop: u8 = 0;
    var h3 = Connection.init(allocator, conn, .{ .ptr = &noop, .onRequest = NoopHandler.onRequest });
    defer h3.deinit();
    try h3.start();
    try std.testing.expectEqual(@as(usize, 3), conn.stream_table.streamCount());
    const control = conn.stream_table.get(3).?;
    try std.testing.expectEqual(@as(u8, 0x00), control.send_buf.items[0]);
    var pos: usize = 1;
    const frame = try frames.decode(control.send_buf.items, &pos);
    try std.testing.expectEqual(@as(?u64, MAX_HEADER_BYTES), frame.settings.max_field_section_size);
    try std.testing.expectEqual(@as(?u64, 0), frame.settings.qpack_max_table_capacity);
    try std.testing.expectEqual(@as(?u64, 0), frame.settings.qpack_blocked_streams);
    try std.testing.expectEqual(@as(usize, control.send_buf.items.len), pos);
    try std.testing.expectEqualSlices(u8, &.{0x02}, conn.stream_table.get(7).?.send_buf.items);
    try std.testing.expectEqualSlices(u8, &.{0x03}, conn.stream_table.get(11).?.send_buf.items);
}

test "http3 request decodes GET headers and writes response" {
    const allocator = std.testing.allocator;
    const conn = try makeTestConn(allocator);
    defer destroyTestConn(conn);
    var capture = TestCapture{ .respond_body = "answer", .respond_content_type = "application/dns-message", .respond_cache_control = "max-age=60" };
    var h3 = Connection.init(allocator, conn, .{ .ptr = &capture, .onRequest = TestCapture.onRequest });
    defer h3.deinit();
    try h3.start();
    const headers = [_]qpack.Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":path", .value = "/dns-query?dns=AA" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "localhost" },
    };
    feedRequest(&h3, 0, &headers, null, false);
    try std.testing.expectEqual(@as(usize, 1), capture.requests);
    try std.testing.expectEqualStrings("GET", capture.method[0..capture.method_len]);
    try std.testing.expectEqualStrings("/dns-query?dns=AA", capture.target[0..capture.target_len]);
    h3.flush();
    const response = decodeResponse(conn.stream_table.get(0).?.send_buf.items);
    try std.testing.expectEqualStrings("200", response.status[0..response.status_len]);
    try std.testing.expectEqualStrings("application/dns-message", response.content_type[0..response.content_type_len]);
    try std.testing.expectEqualStrings("max-age=60", response.cache_control[0..response.cache_control_len]);
    try std.testing.expectEqualStrings("answer", response.body[0..response.body_len]);
    try std.testing.expect(conn.stream_table.get(0).?.send_fin_queued);
}

test "http3 POST waits for fin and buffers data" {
    const allocator = std.testing.allocator;
    const conn = try makeTestConn(allocator);
    defer destroyTestConn(conn);
    var capture = TestCapture{ .respond_body = "ok" };
    var h3 = Connection.init(allocator, conn, .{ .ptr = &capture, .onRequest = TestCapture.onRequest });
    defer h3.deinit();
    try h3.start();
    const headers = [_]qpack.Header{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":path", .value = "/dns-query" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "localhost" },
        .{ .name = "content-type", .value = "application/dns-message" },
    };
    feedRequest(&h3, 0, &headers, "abc", false);
    try std.testing.expectEqual(@as(usize, 0), capture.requests);
    h3.onStreamData(0, &.{}, true);
    try std.testing.expectEqual(@as(usize, 1), capture.requests);
    try std.testing.expectEqualStrings("abc", capture.body[0..capture.body_len]);
    try std.testing.expectEqualStrings("application/dns-message", capture.content_type[0..capture.content_type_len]);
    h3.flush();
    const response = decodeResponse(conn.stream_table.get(0).?.send_buf.items);
    try std.testing.expectEqualStrings("200", response.status[0..response.status_len]);
    try std.testing.expectEqualStrings("ok", response.body[0..response.body_len]);
}

test "http3 rejects blocked qpack and late headers" {
    const allocator = std.testing.allocator;
    const conn = try makeTestConn(allocator);
    defer destroyTestConn(conn);
    var noop: u8 = 0;
    var h3 = Connection.init(allocator, conn, .{ .ptr = &noop, .onRequest = NoopHandler.onRequest });
    defer h3.deinit();
    try h3.start();
    sendPeerSettings(&h3);
    _ = conn.stream_table.openPeerUpTo(0) catch unreachable;
    var blocked_buf: [64]u8 = undefined;
    const blocked_len = frames.encode(&blocked_buf, .{ .headers = &.{ 0x01, 0x00 } }) catch unreachable;
    h3.onStreamData(0, blocked_buf[0..blocked_len], false);
    try std.testing.expectEqual(@as(?u64, QPACK_DECOMPRESSION_FAILED), h3.connection_error);

    const conn2 = try makeTestConn(allocator);
    defer destroyTestConn(conn2);
    var capture = TestCapture{};
    var h3b = Connection.init(allocator, conn2, .{ .ptr = &capture, .onRequest = TestCapture.onRequest });
    defer h3b.deinit();
    try h3b.start();
    const headers = [_]qpack.Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":path", .value = "/dns-query?dns=AA" },
    };
    feedRequest(&h3b, 0, &headers, null, false);
    var late_buf: [128]u8 = undefined;
    const late_len = buildHeaders(&late_buf, &headers);
    h3b.onStreamData(0, late_buf[0..late_len], true);
    try std.testing.expect(h3b.connection_error == null);
    var found_reset = false;
    for (conn2.pending.entries.items) |entry| {
        if (entry.reset and entry.stream_id == 0 and entry.error_code == H3_MESSAGE_ERROR) found_reset = true;
    }
    try std.testing.expect(found_reset);
}

test "http3 header and body limits map to status" {
    const allocator = std.testing.allocator;
    const conn = try makeTestConn(allocator);
    defer destroyTestConn(conn);
    var capture = TestCapture{};
    var h3 = Connection.init(allocator, conn, .{ .ptr = &capture, .onRequest = TestCapture.onRequest });
    defer h3.deinit();
    try h3.start();
    var big_value: [MAX_HEADER_BYTES + 64]u8 = @splat('a');
    const big_headers = [_]qpack.Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":path", .value = "/dns-query?dns=AA" },
        .{ .name = "x-large", .value = &big_value },
    };
    feedRequest(&h3, 0, &big_headers, null, true);
    try std.testing.expect(capture.header_too_large);
    h3.flush();
    const big_response = decodeResponse(conn.stream_table.get(0).?.send_buf.items);
    try std.testing.expectEqualStrings("431", big_response.status[0..big_response.status_len]);

    const conn2 = try makeTestConn(allocator);
    defer destroyTestConn(conn2);
    var capture2 = TestCapture{};
    var h3b = Connection.init(allocator, conn2, .{ .ptr = &capture2, .onRequest = TestCapture.onRequest });
    defer h3b.deinit();
    try h3b.start();
    const post_headers = [_]qpack.Header{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":path", .value = "/dns-query" },
        .{ .name = "content-type", .value = "application/dns-message" },
    };
    const big_body = try allocator.alloc(u8, MAX_BODY_LEN + 1);
    defer allocator.free(big_body);
    @memset(big_body, 'b');
    feedRequest(&h3b, 0, &post_headers, big_body, true);
    try std.testing.expect(capture2.payload_too_large);
    h3b.flush();
    const body_response = decodeResponse(conn2.stream_table.get(0).?.send_buf.items);
    try std.testing.expectEqualStrings("413", body_response.status[0..body_response.status_len]);
}

test "http3 control streams exchange settings and reject protocol errors" {
    const allocator = std.testing.allocator;
    const conn = try makeTestConn(allocator);
    defer destroyTestConn(conn);
    var noop: u8 = 0;
    var h3 = Connection.init(allocator, conn, .{ .ptr = &noop, .onRequest = NoopHandler.onRequest });
    defer h3.deinit();
    try h3.start();
    var settings_buf: [128]u8 = undefined;
    settings_buf[0] = 0x00;
    const settings_len = frames.encode(settings_buf[1..], .{ .settings = .{ .max_field_section_size = 16384, .qpack_max_table_capacity = 0, .qpack_blocked_streams = 0 } }) catch unreachable;
    h3.onStreamData(2, settings_buf[0 .. 1 + settings_len], false);
    try std.testing.expect(h3.settings_received);
    try std.testing.expect(h3.connection_error == null);
    h3.onStreamData(6, &.{0x00}, false);
    try std.testing.expectEqual(@as(?u64, H3_STREAM_CREATION_ERROR), h3.connection_error);

    const conn2 = try makeTestConn(allocator);
    defer destroyTestConn(conn2);
    var h3b = Connection.init(allocator, conn2, .{ .ptr = &noop, .onRequest = NoopHandler.onRequest });
    defer h3b.deinit();
    try h3b.start();
    var missing_buf: [64]u8 = undefined;
    missing_buf[0] = 0x00;
    const goaway_len = frames.encode(missing_buf[1..], .{ .goaway = 0 }) catch unreachable;
    h3b.onStreamData(2, missing_buf[0 .. 1 + goaway_len], false);
    try std.testing.expectEqual(@as(?u64, H3_MISSING_SETTINGS), h3b.connection_error);

    const conn3 = try makeTestConn(allocator);
    defer destroyTestConn(conn3);
    var h3c = Connection.init(allocator, conn3, .{ .ptr = &noop, .onRequest = NoopHandler.onRequest });
    defer h3c.deinit();
    try h3c.start();
    h3c.onStreamData(6, &.{ 0x02, 0x20 }, false);
    try std.testing.expect(h3c.connection_error == null);
    h3c.onStreamData(6, &.{}, true);
    try std.testing.expectEqual(@as(?u64, H3_CLOSED_CRITICAL_STREAM), h3c.connection_error);
}

test "http3 stream close credits client uni exactly once" {
    const allocator = std.testing.allocator;
    const conn = try makeTestConn(allocator);
    defer destroyTestConn(conn);
    var noop: u8 = 0;
    var h3 = Connection.init(allocator, conn, .{ .ptr = &noop, .onRequest = NoopHandler.onRequest });
    defer h3.deinit();
    try h3.start();
    const before_uni = conn.stream_table.max_streams_uni;
    _ = conn.stream_table.openPeerUpTo(2 + 4 * (MAX_STREAMS - 1)) catch unreachable;
    try std.testing.expectError(error.StreamLimitError, conn.stream_table.openPeerUpTo(2 + 4 * MAX_STREAMS));
    h3.onStreamClose(2);
    h3.onStreamClose(2);
    try std.testing.expectEqual(before_uni + 1, conn.stream_table.max_streams_uni);
    _ = conn.stream_table.openPeerUpTo(2 + 4 * MAX_STREAMS) catch unreachable;
    h3.onStreamClose(6);
    try std.testing.expectEqual(before_uni + 2, conn.stream_table.max_streams_uni);
    const before_bidi = conn.stream_table.max_streams_bidi;
    h3.onStreamClose(0);
    h3.onStreamClose(0);
    try std.testing.expectEqual(before_bidi + 1, conn.stream_table.max_streams_bidi);
    h3.onStreamClose(2);
    try std.testing.expectEqual(before_bidi + 1, conn.stream_table.max_streams_bidi);
}

test "http3 unknown uni stream bytes earn flow credit" {
    const allocator = std.testing.allocator;
    const conn = try makeTestConn(allocator);
    defer destroyTestConn(conn);
    var noop: u8 = 0;
    var h3 = Connection.init(allocator, conn, .{ .ptr = &noop, .onRequest = NoopHandler.onRequest });
    defer h3.deinit();
    try h3.start();
    _ = conn.stream_table.openPeerUpTo(14) catch unreachable;
    const base_max_data = conn.stream_table.max_data;
    const base_limit = conn.stream_table.get(14).?.recv_local_limit;
    h3.onStreamData(14, &.{ 0x21, 'a', 'b' }, false);
    try std.testing.expect(h3.connection_error == null);
    try std.testing.expectEqual(base_max_data + 3, conn.stream_table.max_data);
    try std.testing.expectEqual(base_limit + 3, conn.stream_table.get(14).?.recv_local_limit);
    h3.onStreamData(14, &.{ 'c', 'd' }, false);
    try std.testing.expectEqual(base_max_data + 5, conn.stream_table.max_data);
    try std.testing.expectEqual(base_limit + 5, conn.stream_table.get(14).?.recv_local_limit);
}

test "http3 sends goaway on the control stream" {
    const allocator = std.testing.allocator;
    const conn = try makeTestConn(allocator);
    defer destroyTestConn(conn);
    var noop: u8 = 0;
    var h3 = Connection.init(allocator, conn, .{ .ptr = &noop, .onRequest = NoopHandler.onRequest });
    defer h3.deinit();
    try h3.start();
    try h3.sendGoAway(0);
    try std.testing.expect(h3.goaway_sent);
    const control = conn.stream_table.get(3).?;
    try std.testing.expectEqual(@as(u8, 0x00), control.send_buf.items[0]);
    var pos: usize = 1;
    _ = try frames.decode(control.send_buf.items, &pos);
    const second = try frames.decode(control.send_buf.items, &pos);
    try std.testing.expectEqual(@as(u64, 0), second.goaway);
    try std.testing.expectEqual(control.send_buf.items.len, pos);
}

test "http3 request stream is answered before peer settings" {
    const allocator = std.testing.allocator;
    const conn = try makeTestConn(allocator);
    defer destroyTestConn(conn);
    var capture = TestCapture{};
    var h3 = Connection.init(allocator, conn, .{ .ptr = &capture, .onRequest = TestCapture.onRequest });
    defer h3.deinit();
    try h3.start();
    _ = conn.stream_table.openPeerUpTo(0) catch unreachable;
    const headers = [_]qpack.Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":path", .value = "/dns-query?dns=AA" },
    };
    var head_buf: [512]u8 = undefined;
    const head_len = buildHeaders(&head_buf, &headers);
    h3.onStreamData(0, head_buf[0..head_len], true);
    try std.testing.expect(h3.connection_error == null);
    try std.testing.expectEqual(@as(usize, 1), capture.requests);
}

test "http3 wrong stream frames fail connection while unknown frames are ignored" {
    const allocator = std.testing.allocator;
    const cases = [_]frames.Frame{
        .{ .data = "x" },
        .{ .settings = .{ .max_field_section_size = 0 } },
        .{ .goaway = 0 },
        .{ .cancel_push = 0 },
        .{ .max_push_id = 0 },
        .{ .push_promise = .{ .push_id = 0, .field_section = &.{ 0x00, 0x00 } } },
    };
    for (cases) |case| {
        const conn = try makeTestConn(allocator);
        defer destroyTestConn(conn);
        var noop: u8 = 0;
        var h3 = Connection.init(allocator, conn, .{ .ptr = &noop, .onRequest = NoopHandler.onRequest });
        defer h3.deinit();
        try h3.start();
        sendPeerSettings(&h3);
        _ = conn.stream_table.openPeerUpTo(0) catch unreachable;
        var buf: [64]u8 = undefined;
        const len = frames.encode(&buf, case) catch unreachable;
        h3.onStreamData(0, buf[0..len], false);
        try std.testing.expectEqual(@as(?u64, H3_FRAME_UNEXPECTED), h3.connection_error);
    }

    const conn2 = try makeTestConn(allocator);
    defer destroyTestConn(conn2);
    var capture = TestCapture{};
    var h3b = Connection.init(allocator, conn2, .{ .ptr = &capture, .onRequest = TestCapture.onRequest });
    defer h3b.deinit();
    try h3b.start();
    sendPeerSettings(&h3b);
    _ = conn2.stream_table.openPeerUpTo(0) catch unreachable;
    const base_max_data = conn2.stream_table.max_data;
    const base_limit = conn2.stream_table.get(0).?.recv_local_limit;
    var unknown_buf: [2048]u8 = undefined;
    var off: usize = 0;
    off += varint.encode(unknown_buf[off..], 0x21) catch unreachable;
    off += varint.encode(unknown_buf[off..], 1500) catch unreachable;
    @memset(unknown_buf[off .. off + 1500], 'z');
    off += 1500;
    h3b.onStreamData(0, unknown_buf[0..off], false);
    try std.testing.expect(h3b.connection_error == null);
    try std.testing.expectEqual(base_max_data, conn2.stream_table.max_data);
    try std.testing.expectEqual(base_limit, conn2.stream_table.get(0).?.recv_local_limit);
    const headers = [_]qpack.Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":path", .value = "/dns-query?dns=AA" },
    };
    var head_buf: [512]u8 = undefined;
    const head_len = buildHeaders(&head_buf, &headers);
    h3b.onStreamData(0, head_buf[0..head_len], true);
    try std.testing.expect(h3b.connection_error == null);
    try std.testing.expectEqual(@as(usize, 1), capture.requests);
}

test "http3 content length validation rejects malformed duplicate mismatch and excess" {
    const allocator = std.testing.allocator;
    const base_headers = [_]qpack.Header{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":path", .value = "/dns-query" },
        .{ .name = "content-type", .value = "application/dns-message" },
    };
    const duplicate = base_headers ++ [_]qpack.Header{
        .{ .name = "content-length", .value = "3" },
        .{ .name = "content-length", .value = "3" },
    };
    const malformed = base_headers ++ [_]qpack.Header{.{ .name = "content-length", .value = "3x" }};
    const mismatch = base_headers ++ [_]qpack.Header{.{ .name = "content-length", .value = "5" }};
    const excess = base_headers ++ [_]qpack.Header{.{ .name = "content-length", .value = "3" }};
    const valid = base_headers ++ [_]qpack.Header{.{ .name = "content-length", .value = "3" }};
    const cases = [_]struct {
        headers: []const qpack.Header,
        body: []const u8,
        fin: bool,
        want_error: bool,
        want_requests: usize,
    }{
        .{ .headers = &duplicate, .body = "abc", .fin = true, .want_error = true, .want_requests = 1 },
        .{ .headers = &malformed, .body = "abc", .fin = true, .want_error = true, .want_requests = 1 },
        .{ .headers = &mismatch, .body = "abc", .fin = true, .want_error = true, .want_requests = 1 },
        .{ .headers = &excess, .body = "abcd", .fin = false, .want_error = true, .want_requests = 1 },
        .{ .headers = &valid, .body = "abc", .fin = true, .want_error = false, .want_requests = 1 },
    };
    for (cases) |case| {
        const conn = try makeTestConn(allocator);
        defer destroyTestConn(conn);
        var capture = TestCapture{};
        var h3 = Connection.init(allocator, conn, .{ .ptr = &capture, .onRequest = TestCapture.onRequest });
        defer h3.deinit();
        try h3.start();
        feedRequest(&h3, 0, case.headers, case.body, case.fin);
        try std.testing.expectEqual(case.want_error, capture.content_length_error);
        try std.testing.expectEqual(case.want_requests, capture.requests);
        h3.flush();
        const response = decodeResponse(conn.stream_table.get(0).?.send_buf.items);
        if (case.want_error) {
            try std.testing.expectEqualStrings("400", response.status[0..response.status_len]);
        } else {
            try std.testing.expectEqualStrings("200", response.status[0..response.status_len]);
            try std.testing.expectEqual(@as(usize, 3), capture.body_len);
        }
    }
}

test "http3 qpack dynamic references and decoded size errors map correctly" {
    const allocator = std.testing.allocator;
    const dynamic_blocks = [_][]const u8{ &.{ 0x00, 0x00, 0x80 }, &.{ 0x00, 0x80, 0x00 } };
    for (dynamic_blocks) |block| {
        const conn = try makeTestConn(allocator);
        defer destroyTestConn(conn);
        var capture = TestCapture{};
        var h3 = Connection.init(allocator, conn, .{ .ptr = &capture, .onRequest = TestCapture.onRequest });
        defer h3.deinit();
        try h3.start();
        sendPeerSettings(&h3);
        _ = conn.stream_table.openPeerUpTo(0) catch unreachable;
        var buf: [64]u8 = undefined;
        const len = frames.encode(&buf, .{ .headers = block }) catch unreachable;
        h3.onStreamData(0, buf[0..len], true);
        try std.testing.expectEqual(@as(?u64, QPACK_DECOMPRESSION_FAILED), h3.connection_error);
        try std.testing.expectEqual(@as(usize, 0), capture.requests);
        for (conn.pending.entries.items) |entry| {
            try std.testing.expect(!(entry.reset and entry.stream_id == 0));
        }
    }

    const conn2 = try makeTestConn(allocator);
    defer destroyTestConn(conn2);
    var capture2 = TestCapture{};
    var h3b = Connection.init(allocator, conn2, .{ .ptr = &capture2, .onRequest = TestCapture.onRequest });
    defer h3b.deinit();
    try h3b.start();
    sendPeerSettings(&h3b);
    _ = conn2.stream_table.openPeerUpTo(0) catch unreachable;
    var big_value: [MAX_HEADER_BYTES + 64]u8 = @splat('a');
    const big_headers = [_]qpack.Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":path", .value = "/dns-query?dns=AA" },
        .{ .name = "x-large", .value = &big_value },
    };
    var block_buf: [MAX_HEADER_BYTES * 2]u8 = undefined;
    const block_len = qpack.encodeFieldSection(&block_buf, &big_headers) catch unreachable;
    var frame_buf: [MAX_HEADER_BYTES * 2 + 16]u8 = undefined;
    const frame_len = frames.encode(&frame_buf, .{ .headers = block_buf[0..block_len] }) catch unreachable;
    h3b.onStreamData(0, frame_buf[0..frame_len], true);
    try std.testing.expect(h3b.connection_error == null);
    try std.testing.expect(capture2.header_too_large);
    try std.testing.expectEqual(@as(usize, 1), capture2.requests);
    h3b.flush();
    const response = decodeResponse(conn2.stream_table.get(0).?.send_buf.items);
    try std.testing.expectEqualStrings("431", response.status[0..response.status_len]);
}

test "http3 large settings and discarded control payload earn flow credit" {
    const allocator = std.testing.allocator;
    const conn = try makeTestConn(allocator);
    defer destroyTestConn(conn);
    var noop: u8 = 0;
    var h3 = Connection.init(allocator, conn, .{ .ptr = &noop, .onRequest = NoopHandler.onRequest });
    defer h3.deinit();
    try h3.start();
    _ = conn.stream_table.openPeerUpTo(2) catch unreachable;
    var raw: [2048]u8 = undefined;
    var raw_len: usize = 0;
    var i: usize = 0;
    while (i < 400) : (i += 1) {
        const id: u64 = 0x1f * @as(u64, @intCast(i)) + 0x21;
        raw_len += varint.encode(raw[raw_len..], id) catch unreachable;
        raw_len += varint.encode(raw[raw_len..], 0) catch unreachable;
    }
    try std.testing.expect(raw_len > 1024);
    var frame_buf: [4096]u8 = undefined;
    const frame_len = frames.encode(&frame_buf, .{ .settings = .{ .raw = raw[0..raw_len] } }) catch unreachable;
    var stream_buf: [4096 + 1]u8 = undefined;
    stream_buf[0] = 0x00;
    @memcpy(stream_buf[1 .. 1 + frame_len], frame_buf[0..frame_len]);
    const base_max_data = conn.stream_table.max_data;
    const base_limit = conn.stream_table.get(2).?.recv_local_limit;
    const first_len = 1 + frame_len;
    h3.onStreamData(2, stream_buf[0..first_len], false);
    try std.testing.expect(h3.connection_error == null);
    try std.testing.expect(h3.settings_received);
    try std.testing.expectEqual(base_max_data + first_len, conn.stream_table.max_data);
    try std.testing.expectEqual(base_limit + first_len, conn.stream_table.get(2).?.recv_local_limit);

    const after_max_data = conn.stream_table.max_data;
    const after_limit = conn.stream_table.get(2).?.recv_local_limit;
    var unknown_buf: [2060]u8 = undefined;
    var off: usize = 0;
    off += varint.encode(unknown_buf[off..], 0x21) catch unreachable;
    off += varint.encode(unknown_buf[off..], 2048) catch unreachable;
    @memset(unknown_buf[off .. off + 2048], 'q');
    off += 2048;
    h3.onStreamData(2, unknown_buf[0..off], false);
    try std.testing.expect(h3.connection_error == null);
    try std.testing.expectEqual(after_max_data + off, conn.stream_table.max_data);
    try std.testing.expectEqual(after_limit + off, conn.stream_table.get(2).?.recv_local_limit);
}

test "http3 discarded request bytes do not extend flow credit" {
    const allocator = std.testing.allocator;
    const post_headers = [_]qpack.Header{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":path", .value = "/dns-query" },
        .{ .name = "content-type", .value = "application/dns-message" },
    };
    const conn = try makeTestConn(allocator);
    defer destroyTestConn(conn);
    var capture = TestCapture{};
    var h3 = Connection.init(allocator, conn, .{ .ptr = &capture, .onRequest = TestCapture.onRequest });
    defer h3.deinit();
    try h3.start();
    feedRequest(&h3, 0, &post_headers, null, false);
    const base_max_data = conn.stream_table.max_data;
    const base_limit = conn.stream_table.get(0).?.recv_local_limit;
    var frames_buf: [MAX_BODY_LEN + 2048]u8 = undefined;
    var off: usize = 0;
    off += varint.encode(frames_buf[off..], frames.DATA) catch unreachable;
    off += varint.encode(frames_buf[off..], MAX_BODY_LEN + 100) catch unreachable;
    @memset(frames_buf[off .. off + MAX_BODY_LEN + 100], 'a');
    off += MAX_BODY_LEN + 100;
    off += varint.encode(frames_buf[off..], frames.DATA) catch unreachable;
    off += varint.encode(frames_buf[off..], 1000) catch unreachable;
    @memset(frames_buf[off .. off + 1000], 'b');
    off += 1000;
    h3.onStreamData(0, frames_buf[0..off], false);
    try std.testing.expect(capture.payload_too_large);
    try std.testing.expectEqual(base_max_data + MAX_BODY_LEN, conn.stream_table.max_data);
    try std.testing.expectEqual(base_limit + MAX_BODY_LEN, conn.stream_table.get(0).?.recv_local_limit);
    const max_after = conn.stream_table.max_data;
    const limit_after = conn.stream_table.get(0).?.recv_local_limit;
    var extra: [1004]u8 = undefined;
    var extra_len: usize = 0;
    extra_len += varint.encode(extra[extra_len..], frames.DATA) catch unreachable;
    extra_len += varint.encode(extra[extra_len..], 1000) catch unreachable;
    @memset(extra[extra_len .. extra_len + 1000], 'c');
    extra_len += 1000;
    var n: usize = 0;
    while (n < 20) : (n += 1) h3.onStreamData(0, extra[0..extra_len], false);
    try std.testing.expectEqual(max_after, conn.stream_table.max_data);
    try std.testing.expectEqual(limit_after, conn.stream_table.get(0).?.recv_local_limit);
    try std.testing.expect(h3.streams.get(0).?.body_buf == null);

    const conn2 = try makeTestConn(allocator);
    defer destroyTestConn(conn2);
    var capture2 = TestCapture{};
    var h3b = Connection.init(allocator, conn2, .{ .ptr = &capture2, .onRequest = TestCapture.onRequest });
    defer h3b.deinit();
    try h3b.start();
    sendPeerSettings(&h3b);
    _ = conn2.stream_table.openPeerUpTo(0) catch unreachable;
    const b_max = conn2.stream_table.max_data;
    const b_limit = conn2.stream_table.get(0).?.recv_local_limit;
    var head_frame: [16]u8 = undefined;
    var head_off: usize = 0;
    head_off += varint.encode(head_frame[head_off..], frames.HEADERS) catch unreachable;
    head_off += varint.encode(head_frame[head_off..], 40000) catch unreachable;
    h3b.onStreamData(0, head_frame[0..head_off], false);
    try std.testing.expectEqual(b_max, conn2.stream_table.max_data);
    try std.testing.expectEqual(b_limit, conn2.stream_table.get(0).?.recv_local_limit);
    var payload1: [20000]u8 = @splat('h');
    h3b.onStreamData(0, &payload1, false);
    try std.testing.expectEqual(b_max, conn2.stream_table.max_data);
    try std.testing.expectEqual(b_limit, conn2.stream_table.get(0).?.recv_local_limit);
    var payload2: [20000]u8 = @splat('h');
    h3b.onStreamData(0, &payload2, false);
    try std.testing.expectEqual(b_max, conn2.stream_table.max_data);
    try std.testing.expectEqual(b_limit, conn2.stream_table.get(0).?.recv_local_limit);
    try std.testing.expect(capture2.header_too_large);

    const conn3 = try makeTestConn(allocator);
    defer destroyTestConn(conn3);
    var capture3 = TestCapture{};
    var h3c = Connection.init(allocator, conn3, .{ .ptr = &capture3, .onRequest = TestCapture.onRequest });
    defer h3c.deinit();
    try h3c.start();
    const get_headers = [_]qpack.Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":path", .value = "/dns-query?dns=AA" },
    };
    feedRequest(&h3c, 0, &get_headers, null, false);
    try std.testing.expectEqual(@as(usize, 1), capture3.requests);
    const g_max = conn3.stream_table.max_data;
    const g_limit = conn3.stream_table.get(0).?.recv_local_limit;
    var get_extra: [1004]u8 = undefined;
    var get_len: usize = 0;
    get_len += varint.encode(get_extra[get_len..], frames.DATA) catch unreachable;
    get_len += varint.encode(get_extra[get_len..], 1000) catch unreachable;
    @memset(get_extra[get_len .. get_len + 1000], 'd');
    get_len += 1000;
    var j: usize = 0;
    while (j < 20) : (j += 1) h3c.onStreamData(0, get_extra[0..get_len], false);
    try std.testing.expectEqual(g_max, conn3.stream_table.max_data);
    try std.testing.expectEqual(g_limit, conn3.stream_table.get(0).?.recv_local_limit);
}

test "http3 credit bidi stream fails connection on error" {
    const allocator = std.testing.allocator;
    const conn = try makeTestConn(allocator);
    defer destroyTestConn(conn);
    var noop: u8 = 0;
    var h3 = Connection.init(allocator, conn, .{ .ptr = &noop, .onRequest = NoopHandler.onRequest });
    defer h3.deinit();
    try h3.start();
    conn.pending_control[2].deinit(allocator);
    conn.pending_control[2] = .empty;
    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    const saved = conn.allocator;
    conn.allocator = failing.allocator();
    h3.onStreamClose(0);
    conn.allocator = saved;
    try std.testing.expectEqual(@as(?u64, H3_INTERNAL_ERROR), h3.connection_error);
    for (h3.credited_recent) |seen| try std.testing.expect(seen != 0);
}

test "http3 flush stops after abort and retries partial responses" {
    const allocator = std.testing.allocator;
    const headers = [_]qpack.Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":path", .value = "/dns-query?dns=AA" },
    };
    const conn = try makeTestConn(allocator);
    defer destroyTestConn(conn);
    var capture = TestCapture{ .respond_body = "hello world" };
    var h3 = Connection.init(allocator, conn, .{ .ptr = &capture, .onRequest = TestCapture.onRequest });
    defer h3.deinit();
    try h3.start();
    feedRequest(&h3, 0, &headers, null, true);
    const stream = conn.stream_table.get(0).?;
    stream.send_window_limit = 4;
    h3.flush();
    try std.testing.expectEqual(@as(usize, 4), stream.send_buf.items.len);
    stream.send_window_limit = 1024 * 1024;
    h3.flush();
    const response = decodeResponse(stream.send_buf.items);
    try std.testing.expectEqualStrings("200", response.status[0..response.status_len]);
    try std.testing.expectEqualStrings("hello world", response.body[0..response.body_len]);
    try std.testing.expect(!h3.streams.get(0).?.response_ready);

    const conn2 = try makeTestConn(allocator);
    defer destroyTestConn(conn2);
    var capture2 = TestCapture{ .respond_body = "hello world" };
    var h3b = Connection.init(allocator, conn2, .{ .ptr = &capture2, .onRequest = TestCapture.onRequest });
    defer h3b.deinit();
    try h3b.start();
    feedRequest(&h3b, 0, &headers, null, true);
    const stream2 = conn2.stream_table.get(0).?;
    stream2.send_window_limit = 4;
    h3b.flush();
    try std.testing.expectEqual(@as(usize, 4), stream2.send_buf.items.len);
    h3b.onStopSending(0, 0);
    stream2.send_window_limit = 1024 * 1024;
    h3b.flush();
    try std.testing.expectEqual(@as(usize, 4), stream2.send_buf.items.len);
    try std.testing.expect(!h3b.streams.get(0).?.response_ready);

    const conn3 = try makeTestConn(allocator);
    defer destroyTestConn(conn3);
    var capture3 = TestCapture{ .respond_body = "hello world" };
    var h3c = Connection.init(allocator, conn3, .{ .ptr = &capture3, .onRequest = TestCapture.onRequest });
    defer h3c.deinit();
    try h3c.start();
    feedRequest(&h3c, 0, &headers, null, true);
    const stream3 = conn3.stream_table.get(0).?;
    stream3.send_window_limit = 4;
    h3c.flush();
    try std.testing.expectEqual(@as(usize, 4), stream3.send_buf.items.len);
    h3c.onStreamReset(0, 0);
    stream3.send_window_limit = 1024 * 1024;
    h3c.flush();
    try std.testing.expectEqual(@as(usize, 4), stream3.send_buf.items.len);
    try std.testing.expect(!h3c.streams.get(0).?.response_ready);
    var found_reset = false;
    for (conn3.pending.entries.items) |entry| {
        if (entry.reset and entry.stream_id == 0 and entry.error_code == H3_REQUEST_CANCELLED) found_reset = true;
    }
    try std.testing.expect(found_reset);
}

test "http3 critical stream reset and stop sending fail connection" {
    const allocator = std.testing.allocator;
    const conn = try makeTestConn(allocator);
    defer destroyTestConn(conn);
    var noop: u8 = 0;
    var h3 = Connection.init(allocator, conn, .{ .ptr = &noop, .onRequest = NoopHandler.onRequest });
    defer h3.deinit();
    try h3.start();
    sendPeerSettings(&h3);
    h3.onStreamReset(2, 0);
    try std.testing.expectEqual(@as(?u64, H3_CLOSED_CRITICAL_STREAM), h3.connection_error);

    const conn2 = try makeTestConn(allocator);
    defer destroyTestConn(conn2);
    var h3b = Connection.init(allocator, conn2, .{ .ptr = &noop, .onRequest = NoopHandler.onRequest });
    defer h3b.deinit();
    try h3b.start();
    h3b.onStopSending(3, 0);
    try std.testing.expectEqual(@as(?u64, H3_CLOSED_CRITICAL_STREAM), h3b.connection_error);
}
