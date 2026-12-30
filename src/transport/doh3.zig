const std = @import("std");
const runtime_mod = @import("../auth/runtime.zig");
const Runtime = runtime_mod.Runtime;
const SharedStop = runtime_mod.SharedStop;
const cli_query = @import("../cli/query.zig");
const metrics = @import("../metrics.zig");
const dns_message = @import("../dns/message.zig");
const dns_padding = @import("../dns/padding.zig");
const tls_policy = @import("tls.zig");
const doh = @import("doh.zig");
const odoh = @import("../dns/odoh.zig");
const server_mod = @import("quic/server.zig");
const quic_connection = @import("quic/connection.zig");
const quic_tls = @import("quic/tls.zig");
const http3 = @import("http3/connection.zig");

pub const DOH3_ALPN = "h3";
pub const DOH3_PORT = tls_policy.doh_port;
pub const MAX_BODY_LEN: usize = doh.MAX_BODY_LEN;
pub const MAX_HEADER_BYTES: usize = doh.MAX_HEADER_BYTES;
pub const MAX_STREAMS: usize = server_mod.MAX_STREAMS_PER_CONN;
pub const STREAM_STATE_SIZE: usize = http3.STREAM_STATE_SIZE;
pub const MAX_STATE_BYTES_PER_PORT: usize = http3.MAX_STATE_BYTES_PER_PORT;

const Doh3Handler = struct {
    allocator: std.mem.Allocator,
    runtime: *Runtime,
    io: std.Io,
    counters: ?*metrics.Counters,
    max_requests: ?usize,
    odoh_target: ?*const odoh.Target = null,
    completed: usize = 0,
    shutting_down: bool = false,
    server: ?*server_mod.Server = null,
    conns: std.AutoHashMapUnmanaged(u64, *http3.Connection) = .empty,

    fn deinit(self: *Doh3Handler) void {
        var it = self.conns.valueIterator();
        while (it.next()) |conn| {
            conn.*.deinit();
            self.allocator.destroy(conn.*);
        }
        self.conns.deinit(self.allocator);
        self.conns = .empty;
    }

    fn getConn(self: *Doh3Handler, conn: *quic_connection.Connection) ?*http3.Connection {
        return self.conns.get(@intFromPtr(conn));
    }

    fn peerOf(self: *Doh3Handler, conn: *quic_connection.Connection) ?std.Io.net.IpAddress {
        const srv = self.server orelse return null;
        return srv.peerOf(conn);
    }

    fn onClose(ctx: *anyopaque, conn: *quic_connection.Connection) void {
        const self: *Doh3Handler = @ptrCast(@alignCast(ctx));
        if (self.conns.fetchRemove(@intFromPtr(conn))) |kv| {
            kv.value.deinit();
            self.allocator.destroy(kv.value);
        }
    }

    fn onHandshake(ctx: *anyopaque, conn: *quic_connection.Connection) void {
        const self: *Doh3Handler = @ptrCast(@alignCast(ctx));
        var selected_buf: [16]u8 = undefined;
        const selected = conn.tls.selectedAlpn(&selected_buf);
        if (selected == null or !std.mem.eql(u8, selected.?, DOH3_ALPN)) {
            conn.close(conn.now, 0x0a, "alpn");
            return;
        }
        if (self.conns.contains(@intFromPtr(conn))) return;
        const h3 = self.allocator.create(http3.Connection) catch {
            conn.closeApplication(conn.now, http3.H3_INTERNAL_ERROR, "h3");
            return;
        };
        h3.* = http3.Connection.init(self.allocator, conn, .{ .ptr = self, .onRequest = Doh3Handler.onRequest });
        self.conns.put(self.allocator, @intFromPtr(conn), h3) catch {
            h3.deinit();
            self.allocator.destroy(h3);
            conn.closeApplication(conn.now, http3.H3_INTERNAL_ERROR, "h3");
            return;
        };
        h3.start() catch {
            if (self.conns.fetchRemove(@intFromPtr(conn))) |kv| {
                kv.value.deinit();
                self.allocator.destroy(kv.value);
            }
            conn.closeApplication(conn.now, http3.H3_INTERNAL_ERROR, "h3");
        };
    }

    fn closeIfError(conn: *quic_connection.Connection, h3: *http3.Connection) void {
        const code = h3.connectionError() orelse return;
        conn.closeApplication(conn.now, code, "h3");
    }

    fn onStream(ctx: *anyopaque, conn: *quic_connection.Connection, event: server_mod.StreamEvent) void {
        const self: *Doh3Handler = @ptrCast(@alignCast(ctx));
        const h3 = self.getConn(conn) orelse return;
        switch (event) {
            .reset => |r| h3.onStreamReset(r.stream_id, r.error_code),
            .data => |d| h3.onStreamData(d.stream_id, d.bytes, d.fin),
        }
        closeIfError(conn, h3);
    }

    fn onStreamClose(ctx: *anyopaque, conn: *quic_connection.Connection, stream_id: u64) void {
        const self: *Doh3Handler = @ptrCast(@alignCast(ctx));
        const h3 = self.getConn(conn) orelse return;
        h3.onStreamClose(stream_id);
        closeIfError(conn, h3);
    }

    fn onStreamReset(ctx: *anyopaque, conn: *quic_connection.Connection, stream_id: u64, code: u64) void {
        const self: *Doh3Handler = @ptrCast(@alignCast(ctx));
        const h3 = self.getConn(conn) orelse return;
        h3.onStreamReset(stream_id, code);
        closeIfError(conn, h3);
    }

    fn onStopSending(ctx: *anyopaque, conn: *quic_connection.Connection, stream_id: u64, code: u64) void {
        const self: *Doh3Handler = @ptrCast(@alignCast(ctx));
        const h3 = self.getConn(conn) orelse return;
        h3.onStopSending(stream_id, code);
        closeIfError(conn, h3);
    }

    fn flushConn(ctx: *anyopaque, conn: *quic_connection.Connection, _: u64) void {
        const self: *Doh3Handler = @ptrCast(@alignCast(ctx));
        const h3 = self.getConn(conn) orelse return;
        h3.flush();
        closeIfError(conn, h3);
    }

    fn statusResponse(status: doh.Status) http3.Response {
        return .{
            .status = @backingInt(status),
            .allow = if (status == .method_not_allowed) "GET, POST" else null,
        };
    }

    fn initiateShutdown(self: *Doh3Handler) void {
        if (self.shutting_down) return;
        self.shutting_down = true;
        var it = self.conns.valueIterator();
        while (it.next()) |conn| {
            if (conn.*.connection_error != null or conn.*.goaway_sent) continue;
            conn.*.sendGoAway(conn.*.last_client_bidi_id) catch {};
        }
    }

    fn shouldStop(self: *Doh3Handler, shared: ?*const SharedStop) bool {
        if (self.shutting_down) return self.conns.count() == 0;
        const requested = (if (shared) |s| s.shouldStop() else false) or (if (self.max_requests) |max| self.completed >= max else false);
        if (!requested) return false;
        self.initiateShutdown();
        return self.conns.count() == 0;
    }

    fn onRequest(ctx: *anyopaque, h3: *http3.Connection, stream_id: u64, req: *const http3.Request) void {
        const self: *Doh3Handler = @ptrCast(@alignCast(ctx));
        self.answer(h3, stream_id, req);
        self.completed += 1;
        if (self.max_requests) |max| {
            if (self.completed >= max) self.initiateShutdown();
        }
    }

    fn answer(self: *Doh3Handler, h3: *http3.Connection, stream_id: u64, req: *const http3.Request) void {
        if (req.header_too_large) {
            h3.respond(stream_id, statusResponse(.request_header_fields_too_large));
            return;
        }
        if (req.payload_too_large) {
            h3.respond(stream_id, statusResponse(.payload_too_large));
            return;
        }
        if (!req.seen_method or !req.seen_path or req.duplicate or req.content_length_error) {
            h3.respond(stream_id, statusResponse(.bad_request));
            return;
        }
        const is_get = req.method.len == 3 and std.mem.eql(u8, req.method, "GET");
        const is_post = req.method.len == 4 and std.mem.eql(u8, req.method, "POST");
        if (!is_get and !is_post) {
            h3.respond(stream_id, statusResponse(.method_not_allowed));
            return;
        }
        if (is_get) {
            var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
            defer arena.deinit();
            return self.answerQuery(h3, stream_id, req, arena.allocator(), req.target, null, false);
        }
        if (req.content_type) |ct| {
            if (std.mem.eql(u8, ct, doh.odoh_media_type)) {
                var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
                defer arena.deinit();
                return self.answerOdoh(h3, stream_id, req, arena.allocator(), req.body);
            }
        }
        var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        defer arena.deinit();
        self.answerQuery(h3, stream_id, req, arena.allocator(), req.target, req.content_type, true);
    }

    fn answerQuery(
        self: *Doh3Handler,
        h3: *http3.Connection,
        stream_id: u64,
        req: *const http3.Request,
        arena: std.mem.Allocator,
        target: []const u8,
        ct: ?[]const u8,
        is_post: bool,
    ) void {
        const qbody: []u8 = @constCast(req.body);
        const query = doh.dnsQueryFromParts(arena, !is_post, is_post, target, ct, qbody) catch |err| {
            h3.respond(stream_id, statusResponse(doh.statusForError(err)));
            return;
        };
        const request_message = dns_message.Message.parseQuery(arena, query) catch {
            h3.respond(stream_id, statusResponse(.bad_request));
            return;
        };
        const peer = self.peerOf(h3.quic) orelse {
            h3.respond(stream_id, statusResponse(.internal_error));
            return;
        };
        _ = self.runtime.tryMaintenanceTick(self.io);
        const response_buffer = arena.alloc(u8, MAX_BODY_LEN) catch {
            h3.respond(stream_id, statusResponse(.internal_error));
            return;
        };
        if (self.counters) |counters| metrics.bump(&counters.doh3_queries_total);
        const response_bytes = self.runtime.answerFromTcp(query, response_buffer, &peer, self.counters) catch |err| {
            h3.respond(stream_id, statusResponse(if (err == error.BadQuery) .bad_request else .internal_error));
            return;
        };
        const answer_bytes = (dns_padding.padResponse(arena, &request_message, response_bytes) catch {
            h3.respond(stream_id, statusResponse(.internal_error));
            return;
        }) orelse response_bytes;
        const response_message = dns_message.Message.parse(arena, answer_bytes) catch {
            h3.respond(stream_id, statusResponse(.internal_error));
            return;
        };
        const max_age = doh.minTtl(&response_message);
        var cc_buf: [32]u8 = undefined;
        const cc = std.fmt.bufPrint(&cc_buf, "max-age={d}", .{max_age}) catch "max-age=0";
        h3.respond(stream_id, .{
            .status = 200,
            .content_type = doh.dns_message_media_type,
            .cache_control = cc,
            .body = answer_bytes,
        });
    }

    fn answerOdoh(
        self: *Doh3Handler,
        h3: *http3.Connection,
        stream_id: u64,
        req: *const http3.Request,
        arena: std.mem.Allocator,
        body: []const u8,
    ) void {
        const target = self.odoh_target orelse {
            h3.respond(stream_id, statusResponse(.not_found));
            return;
        };
        const opened = odoh.openQuery(arena, target, body) catch |err| {
            h3.respond(stream_id, statusResponse(if (err == error.UnknownKeyId) .unauthorized else .bad_request));
            return;
        };
        const request_message = dns_message.Message.parseQuery(arena, opened.dns_query) catch {
            h3.respond(stream_id, statusResponse(.bad_request));
            return;
        };
        const peer = self.peerOf(h3.quic) orelse {
            h3.respond(stream_id, statusResponse(.internal_error));
            return;
        };
        _ = self.runtime.tryMaintenanceTick(self.io);
        const response_buffer = arena.alloc(u8, MAX_BODY_LEN) catch {
            h3.respond(stream_id, statusResponse(.internal_error));
            return;
        };
        if (self.counters) |counters| metrics.bump(&counters.doh3_queries_total);
        const response_bytes = self.runtime.answerFromTcp(opened.dns_query, response_buffer, &peer, self.counters) catch |err| {
            h3.respond(stream_id, statusResponse(if (err == error.BadQuery) .bad_request else .internal_error));
            return;
        };
        const padded = (dns_padding.padResponse(arena, &request_message, response_bytes) catch {
            h3.respond(stream_id, statusResponse(.internal_error));
            return;
        }) orelse response_bytes;
        const sealed = odoh.sealResponse(arena, self.io, opened.exporter_secret, opened.q_plain, padded) catch {
            h3.respond(stream_id, statusResponse(.internal_error));
            return;
        };
        _ = req;
        h3.respond(stream_id, .{
            .status = 200,
            .content_type = doh.odoh_media_type,
            .cache_control = "no-store",
            .body = sealed,
        });
    }
};

pub fn serveDoh3LoopOnAddress(
    io: std.Io,
    runtime: *Runtime,
    address: *const std.Io.net.IpAddress,
    cert_path: []const u8,
    key_path: []const u8,
    max_requests: ?usize,
    counters: ?*metrics.Counters,
    odoh_target: ?*const odoh.Target,
) !void {
    return serveDoh3LoopOnAddressStop(io, runtime, address, cert_path, key_path, max_requests, counters, odoh_target, null);
}

pub fn serveDoh3LoopOnAddressStop(
    io: std.Io,
    runtime: *Runtime,
    address: *const std.Io.net.IpAddress,
    cert_path: []const u8,
    key_path: []const u8,
    max_requests: ?usize,
    counters: ?*metrics.Counters,
    odoh_target: ?*const odoh.Target,
    shared_stop: ?*const SharedStop,
) !void {
    const allocator = std.heap.page_allocator;
    var creds = quic_tls.ServerCredentials.load(cert_path, key_path) catch return error.TlsIdentityFailed;
    defer creds.deinit();
    var handler = Doh3Handler{
        .allocator = allocator,
        .runtime = runtime,
        .io = io,
        .counters = counters,
        .max_requests = max_requests,
        .odoh_target = odoh_target,
    };
    defer handler.deinit();
    const quic_handler = server_mod.Handler{
        .ptr = &handler,
        .onStream = Doh3Handler.onStream,
        .onHandshake = Doh3Handler.onHandshake,
        .onStreamClose = Doh3Handler.onStreamClose,
        .onStreamReset = Doh3Handler.onStreamReset,
        .onStopSending = Doh3Handler.onStopSending,
        .onClose = Doh3Handler.onClose,
        .flush = Doh3Handler.flushConn,
    };
    var srv = try server_mod.Server.init(allocator, io, address, &creds, quic_handler, 30 * std.time.ns_per_s, DOH3_ALPN);
    handler.server = &srv;
    defer srv.deinit();
    const State = struct {
        handler: *Doh3Handler,
        shared: ?*const SharedStop,
        fn stop(ctx: *anyopaque) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return self.handler.shouldStop(self.shared);
        }
    };
    var state = State{ .handler = &handler, .shared = shared_stop };
    try srv.run(State.stop, &state);
}

const MapCase = struct {
    method_is_get: bool,
    method_is_post: bool,
    target: []const u8,
    content_type: ?[]const u8,
    body_len: usize,
};

fn mapStatus(case: MapCase, dns_ok: bool) doh.Status {
    var body_storage: [2]u8 = .{ 0, 0 };
    const body = body_storage[0..@min(case.body_len, body_storage.len)];
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const query = doh.dnsQueryFromParts(arena.allocator(), case.method_is_get, case.method_is_post, case.target, case.content_type, body) catch |err| {
        return doh.statusForError(err);
    };
    _ = query;
    if (!dns_ok) return .bad_request;
    return .ok;
}

test "DoH/3 mapping: GET answers, wrong path is 404, bad method/media is 415" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    var qbuf: [512]u8 = undefined;
    const q = try cli_query.buildQueryPacket(&qbuf, 0xabcd, "dns.home.arpa.", .A, false);
    var enc: [1024]u8 = undefined;
    const enc_q = std.base64.url_safe_no_pad.Encoder.encode(&enc, q);
    const good_path = try std.fmt.allocPrint(alloc, "/dns-query?dns={s}", .{enc_q});
    const good = try doh.dnsQueryFromParts(alloc, true, false, good_path, null, qbuf[0..0]);
    try std.testing.expect(good.len > 0);
    try std.testing.expectError(error.BadTarget, doh.dnsQueryFromParts(alloc, true, false, "/not-dns-query?dns=abcd", null, qbuf[0..0]));
    try std.testing.expectEqual(doh.Status.unsupported_media_type, mapStatus(.{ .method_is_get = false, .method_is_post = false, .target = "/dns-query", .content_type = null, .body_len = 0 }, true));
    try std.testing.expectEqual(doh.Status.not_found, doh.statusForError(error.BadTarget));
}

test "DoH/3 mapping: media types, malformed bodies, and header limits" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    var qbuf: [512]u8 = undefined;
    const q = try cli_query.buildQueryPacket(&qbuf, 0xdcba, "dns.home.arpa.", .A, false);
    try std.testing.expectError(error.BadContentType, doh.dnsQueryFromParts(alloc, false, true, "/dns-query", "text/plain", qbuf[0..q.len]));
    try std.testing.expectError(error.BadContentType, doh.dnsQueryFromParts(alloc, false, true, "/dns-query", null, qbuf[0..q.len]));
    try std.testing.expectError(error.BadDnsMessage, doh.dnsQueryFromParts(alloc, false, true, "/dns-query", doh.dns_message_media_type, qbuf[0..0]));
    try std.testing.expectEqual(doh.Status.unsupported_media_type, doh.statusForError(error.BadContentType));
    try std.testing.expectEqual(doh.Status.bad_request, doh.statusForError(error.BadDnsMessage));
    try std.testing.expectError(error.BadBase64, doh.dnsQueryFromParts(alloc, true, false, "/dns-query?dns=!!!", null, qbuf[0..0]));
    try std.testing.expectEqual(doh.Status.bad_request, doh.statusForError(error.BadBase64));
    var big: [MAX_BODY_LEN + 1]u8 = undefined;
    try std.testing.expectError(error.BadDnsMessage, doh.dnsQueryFromParts(alloc, false, true, "/dns-query", doh.dns_message_media_type, &big));
    try std.testing.expectEqual(doh.Status.bad_request, doh.statusForError(error.BadDnsMessage));
    var long_target = try alloc.alloc(u8, MAX_HEADER_BYTES + 16);
    @memset(long_target, 'a');
    @memcpy(long_target[0.."/dns-query?dns=".len], "/dns-query?dns=");
    try std.testing.expectError(error.BadDnsMessage, doh.dnsQueryFromParts(alloc, true, false, long_target, null, qbuf[0..0]));
}

fn quicWorstCaseBytes() usize {
    const doq = @import("doq.zig");
    const quic_streams = @import("quic/streams.zig");
    const crypto_buffer_bytes: usize = 3 * 32 * 1024;
    const sent_packet_bytes: usize = 3 * quic_connection.max_sent_packets * quic_connection.SENT_PACKET_BYTES;
    const stream_struct_bytes: usize = (server_mod.MAX_STREAMS_PER_CONN * 2 + 3) * @as(usize, @sizeOf(quic_streams.Stream));
    const bidi_streams: usize = server_mod.MAX_STREAMS_PER_CONN;
    const uni_streams: usize = server_mod.MAX_STREAMS_PER_CONN;
    const per_stream_state: usize = @max(@as(usize, @sizeOf(doq.StreamParser)), STREAM_STATE_SIZE);
    const per_stream_extra: usize = @max(MAX_BODY_LEN, http3.RESPONSE_BUFFER_LEN);
    const reassembler_bytes: usize = bidi_streams * server_mod.INITIAL_MAX_STREAM_DATA_BIDI + uni_streams * server_mod.INITIAL_MAX_STREAM_DATA_UNI;
    const reassembler_beyond_base: usize = reassembler_bytes - server_mod.INITIAL_MAX_DATA;
    const per_conn: usize = @as(usize, @sizeOf(quic_connection.Connection)) + @as(usize, @sizeOf(http3.Connection)) + server_mod.INITIAL_MAX_DATA + reassembler_beyond_base + bidi_streams * (per_stream_state + per_stream_extra) + uni_streams * http3.UNI_STREAM_STATE_SIZE + stream_struct_bytes + crypto_buffer_bytes + sent_packet_bytes;
    return server_mod.MAX_CONNECTIONS * per_conn;
}

test "QUIC worst case stays within the per-port budget" {
    comptime {
        if (quicWorstCaseBytes() > MAX_STATE_BYTES_PER_PORT) @compileError("QUIC worst case exceeds per-port budget");
    }
}

var wire_dummy_ctx: u8 = 0;

fn wireDummyOnStream(_: *anyopaque, _: *quic_connection.Connection, _: quic_connection.StreamEvent) void {}

fn wireMakeConn(allocator: std.mem.Allocator) !*quic_connection.Connection {
    const quic_streams = @import("quic/streams.zig");
    const conn = try allocator.create(quic_connection.Connection);
    conn.* = .{
        .allocator = allocator,
        .handler = .{ .ptr = &wire_dummy_ctx, .onStream = &wireDummyOnStream },
        .stream_table = quic_streams.StreamTable.init(allocator, .{
            .is_server = true,
            .max_streams_bidi = http3.MAX_STREAMS,
            .max_streams_uni = http3.MAX_STREAMS,
            .peer_max_streams_bidi = http3.MAX_STREAMS,
            .peer_max_streams_uni = http3.MAX_STREAMS,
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

fn wireDestroyConn(conn: *quic_connection.Connection) void {
    conn.pending.deinit();
    for (&conn.pending_control) |*queue| queue.deinit(conn.allocator);
    conn.stream_table.deinit();
    conn.allocator.destroy(conn);
}

fn wireFeedSettings(h3: *http3.Connection, conn: *quic_connection.Connection) void {
    const frames = @import("http3/frames.zig");
    _ = conn.stream_table.openPeerUpTo(2) catch unreachable;
    var buf: [128]u8 = undefined;
    buf[0] = 0x00;
    const len = frames.encode(buf[1..], .{ .settings = .{
        .max_field_section_size = http3.MAX_HEADER_BYTES,
        .qpack_max_table_capacity = 0,
        .qpack_blocked_streams = 0,
    } }) catch unreachable;
    h3.onStreamData(2, buf[0 .. 1 + len], false);
}

fn wireFeedRequest(h3: *http3.Connection, conn: *quic_connection.Connection, stream_id: u64, headers: []const @import("http3/qpack.zig").Header, body: ?[]const u8, fin: bool) void {
    const frames = @import("http3/frames.zig");
    const qpack = @import("http3/qpack.zig");
    _ = conn.stream_table.openPeerUpTo(stream_id) catch unreachable;
    var field_buf: [32768]u8 = undefined;
    const field_len = qpack.encodeFieldSection(&field_buf, headers) catch unreachable;
    var head_buf: [33000]u8 = undefined;
    const head_len = frames.encode(&head_buf, .{ .headers = field_buf[0..field_len] }) catch unreachable;
    if (body) |payload| {
        h3.onStreamData(stream_id, head_buf[0..head_len], false);
        var data_buf = std.testing.allocator.alloc(u8, payload.len + 16) catch unreachable;
        defer std.testing.allocator.free(data_buf);
        const data_len = frames.encode(data_buf, .{ .data = payload }) catch unreachable;
        h3.onStreamData(stream_id, data_buf[0..data_len], fin);
    } else {
        h3.onStreamData(stream_id, head_buf[0..head_len], fin);
    }
}

const WireResponse = struct {
    status: [16]u8 = undefined,
    status_len: usize = 0,
    allow: [64]u8 = undefined,
    allow_len: usize = 0,
    body_len: usize = 0,
};

fn wireDecode(bytes: []const u8) WireResponse {
    const frames = @import("http3/frames.zig");
    const qpack = @import("http3/qpack.zig");
    var result = WireResponse{};
    var pos: usize = 0;
    while (pos < bytes.len) {
        const frame = frames.decode(bytes, &pos) catch unreachable;
        switch (frame) {
            .headers => |block| {
                var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
                defer arena.deinit();
                const headers = qpack.decodeFieldSection(arena.allocator(), block, http3.MAX_HEADER_BYTES) catch unreachable;
                for (headers) |header| {
                    if (std.mem.eql(u8, header.name, ":status")) {
                        result.status_len = @min(header.value.len, result.status.len);
                        @memcpy(result.status[0..result.status_len], header.value[0..result.status_len]);
                    } else if (std.mem.eql(u8, header.name, "allow")) {
                        result.allow_len = @min(header.value.len, result.allow.len);
                        @memcpy(result.allow[0..result.allow_len], header.value[0..result.allow_len]);
                    }
                }
            },
            .data => |payload| result.body_len += payload.len,
            else => {},
        }
    }
    return result;
}

fn wireHandler(runtime: *Runtime, allocator: std.mem.Allocator) Doh3Handler {
    return .{
        .allocator = allocator,
        .runtime = runtime,
        .io = undefined,
        .counters = null,
        .max_requests = null,
    };
}

const Wire = struct {
    conn: *quic_connection.Connection,
    h3: *http3.Connection,

    fn init(allocator: std.mem.Allocator, handler: *Doh3Handler) !Wire {
        const conn = try wireMakeConn(allocator);
        errdefer wireDestroyConn(conn);
        const h3 = try allocator.create(http3.Connection);
        errdefer allocator.destroy(h3);
        h3.* = http3.Connection.init(allocator, conn, .{ .ptr = handler, .onRequest = Doh3Handler.onRequest });
        h3.start() catch |err| {
            h3.deinit();
            return err;
        };
        return .{ .conn = conn, .h3 = h3 };
    }

    fn deinit(self: *Wire, allocator: std.mem.Allocator) void {
        self.h3.deinit();
        allocator.destroy(self.h3);
        wireDestroyConn(self.conn);
    }
};

test "wire doh3 status precedence and error mappings" {
    const allocator = std.testing.allocator;
    const qpack = @import("http3/qpack.zig");
    var runtime: Runtime = undefined;
    var handler = wireHandler(&runtime, allocator);
    defer handler.deinit();
    var wire = try Wire.init(allocator, &handler);
    defer wire.deinit(allocator);
    wireFeedSettings(wire.h3, wire.conn);

    var big_value: [http3.MAX_HEADER_BYTES + 64]u8 = @splat('a');
    const h431 = [_]qpack.Header{
        .{ .name = ":method", .value = "PUT" },
        .{ .name = ":path", .value = "/dns-query" },
        .{ .name = "x-large", .value = &big_value },
    };
    var stream: u64 = 0;
    wireFeedRequest(wire.h3, wire.conn, stream, &h431, null, true);
    wire.h3.flush();
    var response = wireDecode(wire.conn.stream_table.get(stream).?.send_buf.items);
    try std.testing.expectEqualStrings("431", response.status[0..response.status_len]);

    const big_body = try allocator.alloc(u8, http3.MAX_BODY_LEN + 1);
    defer allocator.free(big_body);
    @memset(big_body, 'b');
    const h413 = [_]qpack.Header{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":path", .value = "/dns-query" },
        .{ .name = "content-type", .value = "application/dns-message" },
        .{ .name = "content-type", .value = "application/dns-message" },
    };
    stream += 4;
    wireFeedRequest(wire.h3, wire.conn, stream, &h413, big_body, true);
    wire.h3.flush();
    response = wireDecode(wire.conn.stream_table.get(stream).?.send_buf.items);
    try std.testing.expectEqualStrings("413", response.status[0..response.status_len]);

    const h400 = [_]qpack.Header{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":path", .value = "/dns-query" },
        .{ .name = "content-type", .value = "application/dns-message" },
        .{ .name = "content-type", .value = "application/dns-message" },
    };
    stream += 4;
    wireFeedRequest(wire.h3, wire.conn, stream, &h400, null, true);
    wire.h3.flush();
    response = wireDecode(wire.conn.stream_table.get(stream).?.send_buf.items);
    try std.testing.expectEqualStrings("400", response.status[0..response.status_len]);

    const h415 = [_]qpack.Header{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":path", .value = "/dns-query" },
        .{ .name = "content-type", .value = "text/plain" },
    };
    stream += 4;
    wireFeedRequest(wire.h3, wire.conn, stream, &h415, "abc", true);
    wire.h3.flush();
    response = wireDecode(wire.conn.stream_table.get(stream).?.send_buf.items);
    try std.testing.expectEqualStrings("415", response.status[0..response.status_len]);

    const h405 = [_]qpack.Header{
        .{ .name = ":method", .value = "PUT" },
        .{ .name = ":path", .value = "/dns-query" },
    };
    stream += 4;
    wireFeedRequest(wire.h3, wire.conn, stream, &h405, null, true);
    wire.h3.flush();
    response = wireDecode(wire.conn.stream_table.get(stream).?.send_buf.items);
    try std.testing.expectEqualStrings("405", response.status[0..response.status_len]);
    try std.testing.expectEqualStrings("GET, POST", response.allow[0..response.allow_len]);

    const h404 = [_]qpack.Header{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":path", .value = "/dns-query" },
        .{ .name = "content-type", .value = doh.odoh_media_type },
    };
    stream += 4;
    wireFeedRequest(wire.h3, wire.conn, stream, &h404, "abc", true);
    wire.h3.flush();
    response = wireDecode(wire.conn.stream_table.get(stream).?.send_buf.items);
    try std.testing.expectEqualStrings("404", response.status[0..response.status_len]);

    const h400_bad_cl = [_]qpack.Header{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":path", .value = "/dns-query" },
        .{ .name = "content-type", .value = "application/dns-message" },
        .{ .name = "content-length", .value = "5" },
    };
    stream += 4;
    wireFeedRequest(wire.h3, wire.conn, stream, &h400_bad_cl, "abc", true);
    wire.h3.flush();
    response = wireDecode(wire.conn.stream_table.get(stream).?.send_buf.items);
    try std.testing.expectEqualStrings("400", response.status[0..response.status_len]);

    const h400_excess = [_]qpack.Header{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":path", .value = "/dns-query" },
        .{ .name = "content-type", .value = "application/dns-message" },
        .{ .name = "content-length", .value = "2" },
    };
    stream += 4;
    wireFeedRequest(wire.h3, wire.conn, stream, &h400_excess, "abc", false);
    wire.h3.flush();
    response = wireDecode(wire.conn.stream_table.get(stream).?.send_buf.items);
    try std.testing.expectEqualStrings("400", response.status[0..response.status_len]);

    const private_key: [32]u8 = @splat(7);
    const target = odoh.makeTarget(private_key);
    handler.odoh_target = &target;
    const wrong_key: [32]u8 = @splat(9);
    const enc: [16]u8 = @splat(0);
    const odoh_body = try odoh.buildMessage(allocator, odoh.query_message_type, &wrong_key, &enc);
    defer allocator.free(odoh_body);
    const h401 = [_]qpack.Header{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":path", .value = "/dns-query" },
        .{ .name = "content-type", .value = doh.odoh_media_type },
    };
    stream += 4;
    wireFeedRequest(wire.h3, wire.conn, stream, &h401, odoh_body, true);
    wire.h3.flush();
    response = wireDecode(wire.conn.stream_table.get(stream).?.send_buf.items);
    try std.testing.expectEqualStrings("401", response.status[0..response.status_len]);
}

test "wire doh3 request before settings and local reset handling" {
    const allocator = std.testing.allocator;
    const qpack = @import("http3/qpack.zig");
    var runtime: Runtime = undefined;
    var handler = wireHandler(&runtime, allocator);
    defer handler.deinit();
    var wire = try Wire.init(allocator, &handler);
    defer wire.deinit(allocator);
    const put_headers = [_]qpack.Header{
        .{ .name = ":method", .value = "PUT" },
        .{ .name = ":path", .value = "/dns-query" },
    };
    wireFeedRequest(wire.h3, wire.conn, 0, &put_headers, null, true);
    try std.testing.expectEqual(@as(?u64, null), wire.h3.connection_error);
    try std.testing.expectEqual(@as(usize, 1), handler.completed);
    wire.h3.flush();
    const pre_response = wireDecode(wire.conn.stream_table.get(0).?.send_buf.items);
    try std.testing.expectEqualStrings("405", pre_response.status[0..pre_response.status_len]);

    var handler2 = wireHandler(&runtime, allocator);
    defer handler2.deinit();
    var wire2 = try Wire.init(allocator, &handler2);
    defer wire2.deinit(allocator);
    wireFeedSettings(wire2.h3, wire2.conn);

    wireFeedRequest(wire2.h3, wire2.conn, 0, &put_headers, null, true);
    const stream0 = wire2.conn.stream_table.get(0).?;
    stream0.send_window_limit = 4;
    wire2.h3.flush();
    try std.testing.expectEqual(@as(usize, 4), stream0.send_buf.items.len);
    stream0.send_window_limit = 1024 * 1024;
    wire2.h3.flush();
    const full = wireDecode(stream0.send_buf.items);
    try std.testing.expectEqualStrings("405", full.status[0..full.status_len]);
    try std.testing.expectEqualStrings("GET, POST", full.allow[0..full.allow_len]);
    try std.testing.expect(!wire2.h3.streams.get(0).?.response_ready);

    wireFeedRequest(wire2.h3, wire2.conn, 4, &put_headers, null, true);
    const stream4 = wire2.conn.stream_table.get(4).?;
    stream4.send_window_limit = 4;
    wire2.h3.flush();
    try std.testing.expectEqual(@as(usize, 4), stream4.send_buf.items.len);
    wire2.h3.onStopSending(4, 0);
    stream4.send_window_limit = 1024 * 1024;
    wire2.h3.flush();
    try std.testing.expectEqual(@as(usize, 4), stream4.send_buf.items.len);
    try std.testing.expect(!wire2.h3.streams.get(4).?.response_ready);

    wireFeedRequest(wire2.h3, wire2.conn, 8, &put_headers, null, true);
    const stream8 = wire2.conn.stream_table.get(8).?;
    stream8.send_window_limit = 4;
    wire2.h3.flush();
    try std.testing.expectEqual(@as(usize, 4), stream8.send_buf.items.len);
    wire2.h3.onStreamReset(8, 0);
    stream8.send_window_limit = 1024 * 1024;
    wire2.h3.flush();
    try std.testing.expectEqual(@as(usize, 4), stream8.send_buf.items.len);
    try std.testing.expect(!wire2.h3.streams.get(8).?.response_ready);
    var found_reset = false;
    for (wire2.conn.pending.entries.items) |entry| {
        if (entry.reset and entry.stream_id == 8 and entry.error_code == http3.H3_REQUEST_CANCELLED) found_reset = true;
    }
    try std.testing.expect(found_reset);
    wire2.h3.onStopSending(3, 0);
    try std.testing.expectEqual(@as(?u64, http3.H3_CLOSED_CRITICAL_STREAM), wire2.h3.connection_error);
}

test "wire doh3 goaway on stop and max requests" {
    const allocator = std.testing.allocator;
    const frames = @import("http3/frames.zig");
    const qpack = @import("http3/qpack.zig");
    var runtime: Runtime = undefined;
    const put_headers = [_]qpack.Header{
        .{ .name = ":method", .value = "PUT" },
        .{ .name = ":path", .value = "/dns-query" },
    };
    var shared = SharedStop{};
    var handler = wireHandler(&runtime, allocator);
    const conn = try wireMakeConn(allocator);
    defer wireDestroyConn(conn);
    const h3 = try allocator.create(http3.Connection);
    h3.* = http3.Connection.init(allocator, conn, .{ .ptr = &handler, .onRequest = Doh3Handler.onRequest });
    try handler.conns.put(allocator, @intFromPtr(conn), h3);
    defer handler.deinit();
    try h3.start();
    wireFeedSettings(h3, conn);
    wireFeedRequest(h3, conn, 4, &put_headers, null, true);
    try std.testing.expect(!handler.shouldStop(&shared));
    shared.requestStop();
    try std.testing.expect(!handler.shouldStop(&shared));
    try std.testing.expect(h3.goaway_sent);
    try std.testing.expect(!handler.shouldStop(&shared));
    Doh3Handler.onClose(&handler, conn);
    try std.testing.expect(handler.shouldStop(&shared));
    const control = conn.stream_table.get(3).?;
    try std.testing.expectEqual(@as(u8, 0x00), control.send_buf.items[0]);
    var pos: usize = 1;
    _ = try frames.decode(control.send_buf.items, &pos);
    const goaway_frame = try frames.decode(control.send_buf.items, &pos);
    try std.testing.expectEqual(@as(u64, 4), goaway_frame.goaway);

    var handler2 = wireHandler(&runtime, allocator);
    handler2.max_requests = 1;
    const conn2 = try wireMakeConn(allocator);
    defer wireDestroyConn(conn2);
    const h3b = try allocator.create(http3.Connection);
    h3b.* = http3.Connection.init(allocator, conn2, .{ .ptr = &handler2, .onRequest = Doh3Handler.onRequest });
    try handler2.conns.put(allocator, @intFromPtr(conn2), h3b);
    try h3b.start();
    defer handler2.deinit();
    wireFeedSettings(h3b, conn2);
    wireFeedRequest(h3b, conn2, 0, &put_headers, null, true);
    try std.testing.expect(h3b.goaway_sent);
    const control2 = conn2.stream_table.get(3).?;
    try std.testing.expectEqual(@as(u8, 0x00), control2.send_buf.items[0]);
    var pos2: usize = 1;
    _ = try frames.decode(control2.send_buf.items, &pos2);
    const goaway2 = try frames.decode(control2.send_buf.items, &pos2);
    try std.testing.expectEqual(@as(u64, 0), goaway2.goaway);
}
