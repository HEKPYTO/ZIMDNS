const std = @import("std");
const runtime_mod = @import("../auth/runtime.zig");
const Runtime = runtime_mod.Runtime;
const SharedStop = runtime_mod.SharedStop;
const metrics = @import("../metrics.zig");
const listener = @import("../platform/listener.zig");
const tls_policy = @import("tls.zig");
const StreamRegistry = @import("stream_registry.zig");
const server_mod = @import("quic/server.zig");
const quic_connection = @import("quic/connection.zig");
const quic_tls = @import("quic/tls.zig");
const quic_streams = @import("quic/streams.zig");

pub const DOQ_ALPN = tls_policy.doq_alpn;
pub const DOQ_PORT = tls_policy.doq_port;
pub const DOQ_PROTOCOL_ERROR: u64 = 0x2;
pub const MAX_STREAMS: usize = server_mod.MAX_STREAMS_PER_CONN;

const DoqHandler = struct {
    allocator: std.mem.Allocator,
    runtime: *Runtime,
    io: std.Io,
    counters: ?*metrics.Counters,
    max_requests: ?usize,
    completed: usize = 0,
    server: ?*server_mod.Server = null,
    parsers: StreamRegistry.Registry(StreamParser) = .{ .max_entries = MAX_STREAMS },

    fn destroyParser(allocator: std.mem.Allocator, parser: *StreamParser) void {
        allocator.destroy(parser);
    }

    fn keyFor(conn: *quic_connection.Connection, stream_id: u64) StreamRegistry.Key {
        return .{ .connection = @intFromPtr(conn), .stream = stream_id };
    }

    fn parserFor(self: *DoqHandler, conn: *quic_connection.Connection, stream_id: u64) !*StreamParser {
        const key = keyFor(conn, stream_id);
        if (self.parsers.get(key)) |parser| return parser;
        const parser = try self.allocator.create(StreamParser);
        errdefer self.allocator.destroy(parser);
        parser.* = .{};
        try self.parsers.insert(self.allocator, key, parser);
        return parser;
    }

    fn dropParser(self: *DoqHandler, conn: *quic_connection.Connection, stream_id: u64) bool {
        const had = self.parsers.get(keyFor(conn, stream_id)) != null;
        self.parsers.removeOne(self.allocator, keyFor(conn, stream_id), destroyParser);
        return had;
    }

    fn retireParser(self: *DoqHandler, conn: *quic_connection.Connection, stream_id: u64) void {
        _ = self.dropParser(conn, stream_id);
        self.creditStream(conn, stream_id);
    }

    fn creditStream(self: *DoqHandler, conn: *quic_connection.Connection, stream_id: u64) void {
        _ = self;
        if (conn.stream_table.get(stream_id)) |stream| {
            if (stream.stream_credit_returned) return;
            stream.stream_credit_returned = true;
        }
        conn.extendMaxStreamsBidi(1) catch {};
    }

    fn peerOf(self: *DoqHandler, conn: *quic_connection.Connection) ?std.Io.net.IpAddress {
        const srv = self.server orelse return null;
        return srv.peerOf(conn);
    }

    fn onHandshake(ctx: *anyopaque, conn: *quic_connection.Connection) void {
        const self: *DoqHandler = @ptrCast(@alignCast(ctx));
        _ = self;
        var selected_buf: [16]u8 = undefined;
        const selected = conn.tls.selectedAlpn(&selected_buf);
        if (selected == null or !std.mem.eql(u8, selected.?, DOQ_ALPN)) {
            conn.close(conn.now, 0x0a, "alpn");
        }
    }

    fn onClose(ctx: *anyopaque, conn: *quic_connection.Connection) void {
        const self: *DoqHandler = @ptrCast(@alignCast(ctx));
        self.parsers.removeConnection(self.allocator, @intFromPtr(conn), destroyParser);
    }

    fn onStream(ctx: *anyopaque, conn: *quic_connection.Connection, event: server_mod.StreamEvent) void {
        const self: *DoqHandler = @ptrCast(@alignCast(ctx));
        switch (event) {
            .reset => |r| {
                self.retireParser(conn, r.stream_id);
            },
            .data => |d| self.onStreamData(conn, d.stream_id, d.bytes, d.fin),
        }
    }

    fn onStreamData(self: *DoqHandler, conn: *quic_connection.Connection, stream_id: u64, data: []const u8, fin: bool) void {
        if ((stream_id & 0x3) != 0) {
            conn.pending.resetStream(stream_id, DOQ_PROTOCOL_ERROR);
            return;
        }
        if (data.len > 0) {
            conn.extendMaxStreamOffset(stream_id, data.len) catch {
                conn.pending.resetStream(stream_id, DOQ_PROTOCOL_ERROR);
                self.retireParser(conn, stream_id);
                return;
            };
            conn.extendMaxOffset(data.len) catch {
                conn.pending.resetStream(stream_id, DOQ_PROTOCOL_ERROR);
                self.retireParser(conn, stream_id);
                return;
            };
        }
        const parser = self.parserFor(conn, stream_id) catch {
            conn.pending.resetStream(stream_id, DOQ_PROTOCOL_ERROR);
            self.retireParser(conn, stream_id);
            return;
        };
        const fr = parser.feed(data);
        switch (fr) {
            .message => {
                const peer = self.peerOf(conn) orelse {
                    conn.pending.resetStream(stream_id, DOQ_PROTOCOL_ERROR);
                    self.retireParser(conn, stream_id);
                    return;
                };
                if (!self.answer(conn, stream_id, parser, peer)) {
                    conn.pending.resetStream(stream_id, DOQ_PROTOCOL_ERROR);
                    self.retireParser(conn, stream_id);
                    return;
                }
                if (parser.extra) {
                    conn.pending.resetStream(stream_id, DOQ_PROTOCOL_ERROR);
                    self.retireParser(conn, stream_id);
                    return;
                }
            },
            .incomplete => {},
            .protocol_error => {
                conn.pending.resetStream(stream_id, DOQ_PROTOCOL_ERROR);
                self.retireParser(conn, stream_id);
                return;
            },
        }
        if (fin) {
            if (parser.hasMessage()) {
                self.retireParser(conn, stream_id);
            } else {
                conn.pending.resetStream(stream_id, DOQ_PROTOCOL_ERROR);
                self.retireParser(conn, stream_id);
            }
        }
    }

    fn answer(self: *DoqHandler, conn: *quic_connection.Connection, stream_id: u64, parser: *StreamParser, peer: std.Io.net.IpAddress) bool {
        const query = parser.takeMessage();
        parser.markAnswered();
        _ = self.runtime.tryMaintenanceTick(self.io);
        var response_buffer: [listener.TCP_MAX_FRAME_SIZE]u8 = undefined;
        const response = self.runtime.answerFrom(query, &response_buffer, &peer) catch return false;
        if (response.len > listener.TCP_MAX_FRAME_SIZE) return false;
        var framed: [2 + listener.TCP_MAX_FRAME_SIZE]u8 = undefined;
        std.mem.writeInt(u16, framed[0..2], @intCast(response.len), .big);
        @memcpy(framed[2..][0..response.len], response);
        conn.pending.answer(stream_id, framed[0 .. 2 + response.len], DOQ_PROTOCOL_ERROR);
        if (self.counters) |counters| metrics.bump(&counters.doq_queries_total);
        self.completed += 1;
        return true;
    }
};

pub fn ipAddressFromSockaddr(addr: *const std.posix.sockaddr.storage) ?std.Io.net.IpAddress {
    return server_mod.ipAddressFromStorage(addr);
}

pub const StreamParser = struct {
    prefix: [2]u8 = undefined,
    prefix_len: usize = 0,
    msg_len: ?u16 = null,
    payload: [listener.TCP_MAX_FRAME_SIZE]u8 = undefined,
    payload_len: usize = 0,
    ready: ?[]const u8 = null,
    extra: bool = false,
    failed: bool = false,
    taken: bool = false,

    pub const Outcome = enum { incomplete, message, protocol_error };

    pub fn feed(self: *StreamParser, data: []const u8) Outcome {
        if (self.failed) return .protocol_error;
        if (self.answeredOrPending()) {
            if (data.len != 0) {
                self.failed = true;
                return .protocol_error;
            }
            return .incomplete;
        }
        var offset: usize = 0;
        if (self.msg_len == null) {
            while (self.prefix_len < 2 and offset < data.len) : (offset += 1) {
                self.prefix[self.prefix_len] = data[offset];
                self.prefix_len += 1;
            }
            if (self.prefix_len < 2) return .incomplete;
            const len = std.mem.readInt(u16, &self.prefix, .big);
            if (len == 0) {
                self.failed = true;
                return .protocol_error;
            }
            self.msg_len = len;
        }
        const len = self.msg_len.?;
        if (@as(usize, len) > self.payload.len) {
            self.failed = true;
            return .protocol_error;
        }
        while (self.payload_len < len and offset < data.len) : (offset += 1) {
            self.payload[self.payload_len] = data[offset];
            self.payload_len += 1;
        }
        if (self.payload_len < len) return .incomplete;
        self.ready = self.payload[0..len];
        if (offset < data.len) self.extra = true;
        return .message;
    }

    fn answeredOrPending(self: *const StreamParser) bool {
        return self.ready != null or self.extra or self.taken;
    }

    pub fn hasMessage(self: *const StreamParser) bool {
        return self.ready != null or self.taken;
    }

    pub fn answered(self: *const StreamParser) bool {
        return self.taken;
    }

    pub fn takeMessage(self: *StreamParser) []const u8 {
        const message = self.ready orelse &.{};
        self.ready = null;
        self.taken = true;
        return message;
    }

    pub fn markAnswered(self: *StreamParser) void {
        self.taken = true;
    }
};

pub fn serveDoqLoopOnAddress(
    io: std.Io,
    runtime: *Runtime,
    address: *const std.Io.net.IpAddress,
    cert_path: []const u8,
    key_path: []const u8,
    max_requests: ?usize,
    counters: ?*metrics.Counters,
) !void {
    return serveDoqLoopOnAddressStop(io, runtime, address, cert_path, key_path, max_requests, counters, null);
}

pub fn serveDoqLoopOnAddressStop(
    io: std.Io,
    runtime: *Runtime,
    address: *const std.Io.net.IpAddress,
    cert_path: []const u8,
    key_path: []const u8,
    max_requests: ?usize,
    counters: ?*metrics.Counters,
    shared_stop: ?*const SharedStop,
) !void {
    const allocator = std.heap.page_allocator;
    var creds = quic_tls.ServerCredentials.load(cert_path, key_path) catch return error.TlsIdentityFailed;
    defer creds.deinit();
    var handler = DoqHandler{
        .allocator = allocator,
        .runtime = runtime,
        .io = io,
        .counters = counters,
        .max_requests = max_requests,
    };
    defer handler.parsers.deinit(allocator, DoqHandler.destroyParser);
    const quic_handler = server_mod.Handler{
        .ptr = &handler,
        .onStream = DoqHandler.onStream,
        .onHandshake = DoqHandler.onHandshake,
        .onClose = DoqHandler.onClose,
    };
    var srv = try server_mod.Server.init(allocator, io, address, &creds, quic_handler, 30 * std.time.ns_per_s, DOQ_ALPN);
    handler.server = &srv;
    defer srv.deinit();
    const State = struct {
        handler: *DoqHandler,
        shared: ?*const SharedStop,
        fn stop(ctx: *anyopaque) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (self.shared) |shared| if (shared.shouldStop()) return true;
            if (self.handler.max_requests) |max| return self.handler.completed >= max;
            return false;
        }
    };
    var state = State{ .handler = &handler, .shared = shared_stop };
    try srv.run(State.stop, &state);
}

test "a framed message survives a split length prefix" {
    var parser: StreamParser = .{};
    try std.testing.expectEqual(StreamParser.Outcome.incomplete, parser.feed(&.{0x00}));
    const message = [_]u8{ 0x00, 0x02, 0x01, 0x02 };
    try std.testing.expectEqual(StreamParser.Outcome.incomplete, parser.feed(message[1..3]));
    try std.testing.expectEqual(StreamParser.Outcome.message, parser.feed(message[3..]));
    try std.testing.expectEqualSlices(u8, &.{ 0x01, 0x02 }, parser.takeMessage());
}

test "a zero-length frame is a protocol error" {
    var parser: StreamParser = .{};
    try std.testing.expectEqual(StreamParser.Outcome.protocol_error, parser.feed(&.{ 0x00, 0x00 }));
}

test "an exact 65535 byte stream completes and an extra byte rejects" {
    var parser: StreamParser = .{};
    var prefix: [2]u8 = undefined;
    std.mem.writeInt(u16, &prefix, @intCast(listener.TCP_MAX_FRAME_SIZE), .big);
    try std.testing.expectEqual(StreamParser.Outcome.incomplete, parser.feed(&prefix));
    var body: [listener.TCP_MAX_FRAME_SIZE]u8 = @splat(0xab);
    try std.testing.expectEqual(StreamParser.Outcome.message, parser.feed(&body));
    const message = parser.takeMessage();
    try std.testing.expectEqual(@as(usize, listener.TCP_MAX_FRAME_SIZE), message.len);
    parser.markAnswered();
    try std.testing.expectEqual(StreamParser.Outcome.protocol_error, parser.feed(&.{0x00}));
}

test "a stream body past 65535 bytes flags extra and rejects further data" {
    var parser: StreamParser = .{};
    var prefix: [2]u8 = undefined;
    std.mem.writeInt(u16, &prefix, std.math.maxInt(u16), .big);
    try std.testing.expectEqual(StreamParser.Outcome.incomplete, parser.feed(&prefix));
    var chunk: [4096]u8 = @splat(0xcd);
    var fed: usize = 0;
    while (fed + chunk.len < 65535) : (fed += chunk.len) {
        try std.testing.expectEqual(StreamParser.Outcome.incomplete, parser.feed(&chunk));
    }
    try std.testing.expectEqual(StreamParser.Outcome.incomplete, parser.feed(chunk[0 .. 65535 - fed - 1]));
    try std.testing.expectEqual(StreamParser.Outcome.message, parser.feed(&chunk));
    try std.testing.expect(parser.extra);
    _ = parser.takeMessage();
    parser.markAnswered();
    try std.testing.expectEqual(StreamParser.Outcome.protocol_error, parser.feed(&.{0x00}));
}

test "a second query on one stream is a protocol error" {
    var parser: StreamParser = .{};
    const first = [_]u8{ 0x00, 0x02, 0x01, 0x02 };
    try std.testing.expectEqual(StreamParser.Outcome.message, parser.feed(&first));
    _ = parser.takeMessage();
    parser.markAnswered();
    const second = [_]u8{ 0x00, 0x02, 0x03, 0x04 };
    try std.testing.expectEqual(StreamParser.Outcome.protocol_error, parser.feed(&second));
}

test "an empty final chunk after an answer ends quietly" {
    var parser: StreamParser = .{};
    const framed = [_]u8{ 0x00, 0x01, 0x07 };
    try std.testing.expectEqual(StreamParser.Outcome.message, parser.feed(&framed));
    _ = parser.takeMessage();
    parser.markAnswered();
    try std.testing.expectEqual(StreamParser.Outcome.incomplete, parser.feed(&.{}));
}

test "a bad TLS identity fails the DoQ loop instead of binding" {
    var runtime = try Runtime.fromZoneText(test_zone);
    defer runtime.deinit();
    const address = std.Io.net.IpAddress{ .ip4 = .loopback(0) };
    const result = serveDoqLoopOnAddress(std.Io.Threaded.global_single_threaded.io(), &runtime, &address, "/nonexistent/cert.pem", "/nonexistent/key.pem", null, null);
    try std.testing.expectError(error.TlsIdentityFailed, result);
}

var doq_test_noop_ctx: u8 = 0;

fn doqTestNoopStream(ptr: *anyopaque, conn: *quic_connection.Connection, event: server_mod.StreamEvent) void {
    _ = ptr;
    _ = conn;
    _ = event;
}

fn makeDoqTestConn(allocator: std.mem.Allocator) !*quic_connection.Connection {
    const conn = try allocator.create(quic_connection.Connection);
    conn.* = .{
        .allocator = allocator,
        .handler = .{ .ptr = @ptrCast(&doq_test_noop_ctx), .onStream = &doqTestNoopStream },
        .stream_table = quic_streams.StreamTable.init(allocator, .{
            .is_server = true,
            .max_streams_bidi = MAX_STREAMS,
            .max_streams_uni = MAX_STREAMS,
        }),
    };
    conn.pending.allocator = allocator;
    return conn;
}

fn destroyDoqTestConn(conn: *quic_connection.Connection) void {
    conn.pending.deinit();
    for (&conn.pending_control) |*queue| queue.deinit(conn.allocator);
    conn.stream_table.deinit();
    conn.allocator.destroy(conn);
}

test "doq stream errors return max streams credit exactly once" {
    const allocator = std.testing.allocator;
    var runtime = try Runtime.fromZoneText(test_zone);
    defer runtime.deinit();
    var handler = DoqHandler{
        .allocator = allocator,
        .runtime = &runtime,
        .io = std.Io.Threaded.global_single_threaded.io(),
        .counters = null,
        .max_requests = null,
    };
    defer handler.parsers.deinit(allocator, DoqHandler.destroyParser);
    const conn = try makeDoqTestConn(allocator);
    defer destroyDoqTestConn(conn);
    const base = conn.stream_table.max_streams_bidi;
    try std.testing.expectEqual(@as(u64, MAX_STREAMS), base);
    var i: u64 = 0;
    while (i < 24) : (i += 1) {
        _ = try conn.stream_table.openPeerUpTo(i * 4);
        DoqHandler.onStream(&handler, conn, .{ .data = .{ .stream_id = i * 4, .bytes = &.{ 0x00, 0x00 }, .fin = false } });
    }
    try std.testing.expectEqual(base + 24, conn.stream_table.max_streams_bidi);
    try std.testing.expectEqual(@as(usize, 0), handler.parsers.count());
    i = 0;
    while (i < 24) : (i += 1) {
        DoqHandler.onStream(&handler, conn, .{ .reset = .{ .stream_id = i * 4, .error_code = DOQ_PROTOCOL_ERROR } });
    }
    try std.testing.expectEqual(base + 24, conn.stream_table.max_streams_bidi);
    _ = try conn.stream_table.openPeerUpTo(96);
    DoqHandler.onStream(&handler, conn, .{ .data = .{ .stream_id = 96, .bytes = &.{ 0x00, 0x01, 0x07 }, .fin = false } });
    try std.testing.expectEqual(base + 25, conn.stream_table.max_streams_bidi);
    _ = try conn.stream_table.openPeerUpTo(100);
    DoqHandler.onStream(&handler, conn, .{ .data = .{ .stream_id = 100, .bytes = &.{0x00}, .fin = true } });
    try std.testing.expectEqual(base + 26, conn.stream_table.max_streams_bidi);
    i = 0;
    while (i < MAX_STREAMS) : (i += 1) {
        const parser = try allocator.create(StreamParser);
        parser.* = .{};
        try handler.parsers.insert(allocator, .{ .connection = @intFromPtr(conn), .stream = 1000 + i }, parser);
    }
    _ = try conn.stream_table.openPeerUpTo(104);
    DoqHandler.onStream(&handler, conn, .{ .data = .{ .stream_id = 104, .bytes = &.{ 0x00, 0x00 }, .fin = false } });
    try std.testing.expectEqual(base + 27, conn.stream_table.max_streams_bidi);
    DoqHandler.onStream(&handler, conn, .{ .data = .{ .stream_id = 104, .bytes = &.{ 0x00, 0x00 }, .fin = false } });
    DoqHandler.onStream(&handler, conn, .{ .reset = .{ .stream_id = 104, .error_code = DOQ_PROTOCOL_ERROR } });
    try std.testing.expectEqual(base + 27, conn.stream_table.max_streams_bidi);
}

const test_zone =
    \\$ORIGIN home.arpa.
    \\$TTL 3600
    \\@ IN SOA ns1.home.arpa. hostmaster.home.arpa. 1 3600 900 1209600 3600
    \\@ IN NS ns1.home.arpa.
    \\dns IN A 192.168.1.1
    \\
;

test "a peer address maps IPv4, IPv6, and v4-mapped forms" {
    var v4_storage = std.mem.zeroes(std.posix.sockaddr.storage);
    {
        const in: *std.posix.sockaddr.in = @ptrCast(@alignCast(&v4_storage));
        in.family = std.posix.AF.INET;
        in.port = std.mem.nativeToBig(u16, 5347);
        in.addr = @bitCast([4]u8{ 127, 0, 0, 1 });
    }
    const v4 = ipAddressFromSockaddr(&v4_storage).?;
    try std.testing.expectEqual(@as([4]u8, .{ 127, 0, 0, 1 }), v4.ip4.bytes);
    try std.testing.expectEqual(@as(u16, 5347), v4.ip4.port);

    const v6_bytes = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    var v6_storage = std.mem.zeroes(std.posix.sockaddr.storage);
    {
        const in6: *std.posix.sockaddr.in6 = @ptrCast(@alignCast(&v6_storage));
        in6.family = std.posix.AF.INET6;
        in6.port = std.mem.nativeToBig(u16, 5353);
        @memcpy(@as(*[16]u8, @ptrCast(&in6.addr)), &v6_bytes);
    }
    const v6 = ipAddressFromSockaddr(&v6_storage).?;
    try std.testing.expectEqual(@as([4]u8, .{ 0x20, 0x01, 0x0d, 0xb8 }) ++ @as([12]u8, .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }), v6.ip6.bytes);
    try std.testing.expectEqual(@as(u16, 5353), v6.ip6.port);

    const mapped_bytes = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 80 };
    var mapped_storage = std.mem.zeroes(std.posix.sockaddr.storage);
    {
        const in6: *std.posix.sockaddr.in6 = @ptrCast(@alignCast(&mapped_storage));
        in6.family = std.posix.AF.INET6;
        in6.port = std.mem.nativeToBig(u16, 853);
        @memcpy(@as(*[16]u8, @ptrCast(&in6.addr)), &mapped_bytes);
    }
    const mapped_result = ipAddressFromSockaddr(&mapped_storage).?;
    try std.testing.expectEqual(@as([4]u8, .{ 192, 0, 2, 80 }), mapped_result.ip4.bytes);
    try std.testing.expectEqual(@as(u16, 853), mapped_result.ip4.port);
}
