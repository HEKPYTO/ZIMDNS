const std = @import("std");
const types = @import("types.zig");
const crypto = @import("crypto.zig");
const frame = @import("frame.zig");
const connection = @import("connection.zig");
const tls = @import("tls.zig");
const varint = @import("varint.zig");

pub const Connection = connection.Connection;
pub const Handler = connection.Handler;
pub const StreamEvent = connection.StreamEvent;

pub const MAX_CONNECTIONS: usize = 32;
pub const MAX_CONNECTIONS_PER_SOURCE: usize = 4;
pub const MAX_STREAMS_PER_CONN: usize = 16;
pub const INITIAL_MAX_DATA: usize = 1024 * 1024;
pub const INITIAL_MAX_STREAM_DATA_BIDI: usize = 128 * 1024;
pub const INITIAL_MAX_STREAM_DATA_UNI: usize = 16 * 1024;

pub const Error = error{
    SocketFailed,
    EntropyUnavailable,
    PollFailed,
};

const libc = struct {
    extern "c" fn socket(domain: c_uint, sock_type: c_uint, protocol: c_uint) c_int;
    extern "c" fn fcntl(fd: c_int, cmd: c_int, ...) c_int;
    extern "c" fn bind(sockfd: c_int, address: ?*const std.posix.sockaddr, address_len: std.posix.socklen_t) c_int;
    extern "c" fn recvfrom(sockfd: c_int, buf: [*]u8, len: usize, flags: c_int, src_addr: ?*std.posix.sockaddr, addrlen: ?*std.posix.socklen_t) isize;
    extern "c" fn sendto(sockfd: c_int, buf: [*]const u8, len: usize, flags: c_int, dest_addr: ?*const std.posix.sockaddr, addrlen: std.posix.socklen_t) isize;
    extern "c" fn close(fd: c_int) c_int;
    extern "c" fn poll(fds: [*]std.posix.pollfd, nfds: std.posix.nfds_t, timeout: c_int) c_int;
    extern "c" fn getsockname(fd: c_int, address: ?*std.posix.sockaddr, address_len: *std.posix.socklen_t) c_int;
};

const token_window_ns: u64 = 10 * std.time.ns_per_s;

const PeerBinding = struct {
    family: u8,
    addr: [16]u8,

    fn fromSockaddr(peer: *const std.posix.sockaddr.storage, peer_len: std.posix.socklen_t) ?PeerBinding {
        const plen: usize = @intCast(peer_len);
        if (peer.family == std.posix.AF.INET) {
            if (plen < @sizeOf(std.posix.sockaddr.in)) return null;
            const in: *const std.posix.sockaddr.in = @ptrCast(@alignCast(peer));
            var binding = PeerBinding{ .family = 4, .addr = @splat(0) };
            @memcpy(binding.addr[0..4], std.mem.asBytes(&in.addr));
            return binding;
        }
        if (peer.family == std.posix.AF.INET6) {
            if (plen < @sizeOf(std.posix.sockaddr.in6)) return null;
            const in6: *const std.posix.sockaddr.in6 = @ptrCast(@alignCast(peer));
            var binding = PeerBinding{ .family = 6, .addr = @splat(0) };
            @memcpy(&binding.addr, std.mem.asBytes(&in6.addr));
            return binding;
        }
        return null;
    }

    fn byteLen(self: *const PeerBinding) usize {
        return 1 + if (self.family == 4) @as(usize, 4) else 16;
    }

    fn write(self: *const PeerBinding, out: []u8) void {
        out[0] = self.family;
        const len = self.byteLen() - 1;
        @memcpy(out[1 .. 1 + len], self.addr[0..len]);
    }

    fn matches(self: *const PeerBinding, bytes: []const u8) bool {
        if (bytes.len != self.byteLen()) return false;
        if (bytes[0] != self.family) return false;
        return std.mem.eql(u8, self.addr[0 .. bytes.len - 1], bytes[1..]);
    }
};

pub const TokenSecret = struct {
    bytes: [32]u8,

    pub fn generate(io: std.Io) !TokenSecret {
        var secret: TokenSecret = undefined;
        try io.randomSecure(&secret.bytes);
        return secret;
    }

    pub fn mint(
        self: *const TokenSecret,
        out: []u8,
        version: u32,
        peer: *const std.posix.sockaddr.storage,
        peer_len: std.posix.socklen_t,
        retry_scid: *const types.ConnectionId,
        odcid: *const types.ConnectionId,
        now: u64,
    ) []u8 {
        const binding = PeerBinding.fromSockaddr(peer, peer_len) orelse return &.{};
        if (odcid.len > types.max_cid_len or retry_scid.len > types.max_cid_len) return &.{};
        const blen = binding.byteLen();
        const need = 4 + 8 + 1 + odcid.slice().len + 1 + retry_scid.slice().len + blen + 32;
        if (out.len < need) return &.{};
        var pos: usize = 0;
        std.mem.writeInt(u32, out[pos..][0..4], version, .big);
        pos += 4;
        std.mem.writeInt(u64, out[pos..][0..8], now, .big);
        pos += 8;
        out[pos] = odcid.len;
        pos += 1;
        @memcpy(out[pos..][0..odcid.slice().len], odcid.slice());
        pos += odcid.slice().len;
        out[pos] = retry_scid.len;
        pos += 1;
        @memcpy(out[pos..][0..retry_scid.slice().len], retry_scid.slice());
        pos += retry_scid.slice().len;
        binding.write(out[pos..]);
        pos += blen;
        std.crypto.auth.hmac.sha2.HmacSha256.create(out[pos..][0..32], out[0..pos], &self.bytes);
        pos += 32;
        return out[0..pos];
    }

    pub fn check(
        self: *const TokenSecret,
        token: []const u8,
        version: u32,
        peer: *const std.posix.sockaddr.storage,
        peer_len: std.posix.socklen_t,
        dcid: *const types.ConnectionId,
        now: u64,
    ) ?types.ConnectionId {
        const binding = PeerBinding.fromSockaddr(peer, peer_len) orelse return null;
        const blen = binding.byteLen();
        if (token.len < 4 + 8 + 1 + 1 + blen + 32) return null;
        if (std.mem.readInt(u32, token[0..4], .big) != version) return null;
        const minted = std.mem.readInt(u64, token[4..12], .big);
        if (now < minted or now - minted > token_window_ns) return null;
        var pos: usize = 12;
        const odcid_len: usize = token[pos];
        pos += 1;
        if (odcid_len > types.max_cid_len or token.len < pos + odcid_len + 1) return null;
        const odcid = types.ConnectionId.init(token[pos .. pos + odcid_len]) catch return null;
        pos += odcid_len;
        const rscid_len: usize = token[pos];
        pos += 1;
        if (rscid_len > types.max_cid_len) return null;
        if (pos + rscid_len + blen + 32 != token.len) return null;
        if (rscid_len != dcid.slice().len or !std.mem.eql(u8, token[pos .. pos + rscid_len], dcid.slice())) return null;
        pos += rscid_len;
        if (!binding.matches(token[pos .. pos + blen])) return null;
        pos += blen;
        var expect: [32]u8 = undefined;
        std.crypto.auth.hmac.sha2.HmacSha256.create(&expect, token[0..pos], &self.bytes);
        var diff: u8 = 0;
        for (expect, token[pos..][0..32]) |a, b| diff |= a ^ b;
        if (diff != 0) return null;
        return odcid;
    }
};

fn statelessResponseAllowed(response_len: usize, datagram_len: usize) bool {
    const limit = std.math.mul(u64, @as(u64, @intCast(datagram_len)), 3) catch std.math.maxInt(u64);
    return @as(u64, @intCast(response_len)) <= limit;
}

const RecvAction = enum { retry, would_block, failed };

const ReadResult = enum { datagram, would_block, failed };

fn recvErrorAction(err: c_int) RecvAction {
    if (err == 4) return .retry;
    if (err == 11 or err == 35) return .would_block;
    return .failed;
}

const max_datagrams_per_step: usize = 64;

fn admissionAllows(conn_count: usize, source_count: usize) bool {
    return conn_count < MAX_CONNECTIONS and source_count < MAX_CONNECTIONS_PER_SOURCE;
}

fn encodeRetryPacket(
    out: []u8,
    version: u32,
    client_scid: types.ConnectionId,
    retry_scid: types.ConnectionId,
    odcid: types.ConnectionId,
    token: []const u8,
) !usize {
    const need = 1 + 4 + 1 + client_scid.slice().len + 1 + retry_scid.slice().len + token.len + 16;
    if (out.len < need) return error.BufferTooSmall;
    var pos: usize = 0;
    out[pos] = 0xf0;
    pos += 1;
    std.mem.writeInt(u32, out[pos..][0..4], version, .big);
    pos += 4;
    out[pos] = client_scid.len;
    pos += 1;
    @memcpy(out[pos..][0..client_scid.slice().len], client_scid.slice());
    pos += client_scid.slice().len;
    out[pos] = retry_scid.len;
    pos += 1;
    @memcpy(out[pos..][0..retry_scid.slice().len], retry_scid.slice());
    pos += retry_scid.slice().len;
    @memcpy(out[pos..][0..token.len], token);
    pos += token.len;
    const tag = try crypto.retryIntegrityTag(odcid.slice(), out[0..pos]);
    @memcpy(out[pos..][0..16], &tag);
    pos += 16;
    return pos;
}

fn encodeVersionNegotiation(
    out: []u8,
    client_scid: types.ConnectionId,
    client_dcid: types.ConnectionId,
) !usize {
    const need = 1 + 4 + 1 + client_scid.slice().len + 1 + client_dcid.slice().len + 4;
    if (out.len < need) return error.BufferTooSmall;
    var pos: usize = 0;
    out[pos] = 0xc0;
    pos += 1;
    std.mem.writeInt(u32, out[pos..][0..4], 0, .big);
    pos += 4;
    out[pos] = client_scid.len;
    pos += 1;
    @memcpy(out[pos..][0..client_scid.slice().len], client_scid.slice());
    pos += client_scid.slice().len;
    out[pos] = client_dcid.len;
    pos += 1;
    @memcpy(out[pos..][0..client_dcid.slice().len], client_dcid.slice());
    pos += client_dcid.slice().len;
    std.mem.writeInt(u32, out[pos..][0..4], types.Version.v1, .big);
    pos += 4;
    return pos;
}

fn encodeStatelessClose(
    out: []u8,
    version: u32,
    dcid: types.ConnectionId,
    scid: types.ConnectionId,
    packet_dcid: types.ConnectionId,
) !usize {
    var frame_buf: [32]u8 = undefined;
    const flen = try frame.encode(&frame_buf, frame.Frame{ .connection_close = .{
        .error_code = 0,
        .frame_type = 0,
        .reason = &.{},
        .is_application = false,
    } });
    const need = 1 + 4 + 1 + dcid.slice().len + 1 + scid.slice().len + 1 + 1 + 4 + flen + 16;
    if (out.len < need) return error.BufferTooSmall;
    const secrets = try crypto.deriveInitialSecrets(packet_dcid.slice());
    const keys = try crypto.derivePacketKeys(&secrets.server, .aes_128_gcm_sha256);
    var pos: usize = 0;
    out[pos] = 0xc3;
    pos += 1;
    std.mem.writeInt(u32, out[pos..][0..4], version, .big);
    pos += 4;
    out[pos] = dcid.len;
    pos += 1;
    @memcpy(out[pos..][0..dcid.slice().len], dcid.slice());
    pos += dcid.slice().len;
    out[pos] = scid.len;
    pos += 1;
    @memcpy(out[pos..][0..scid.slice().len], scid.slice());
    pos += scid.slice().len;
    pos += try varint.encode(out[pos..], 0);
    const length = 4 + flen + 16;
    pos += try varint.encode(out[pos..], length);
    const pn_offset = pos;
    std.mem.writeInt(u32, out[pos..][0..4], 0, .big);
    pos += 4;
    const tagged_len = try crypto.encryptPayload(&keys, 0, out[0..pos], frame_buf[0..flen], out[pos..]);
    const total = pos + tagged_len;
    const sample: [16]u8 = out[pn_offset + 4 ..][0..16].*;
    const mask = try crypto.headerProtectionMask(&keys, &sample);
    out[0] ^= mask[0] & 0x0f;
    for (0..4) |i| out[pn_offset + i] ^= mask[1 + i];
    return total;
}

const CidKey = struct {
    len: usize,
    bytes: [types.max_cid_len]u8,

    fn init(cid: *const types.ConnectionId) CidKey {
        const slice = cid.slice();
        var key = CidKey{ .len = slice.len, .bytes = @splat(0) };
        @memcpy(key.bytes[0..slice.len], slice);
        return key;
    }
};

const ConnRecord = struct {
    conn: *Connection,
    peer: std.posix.sockaddr.storage,
    peer_len: std.posix.socklen_t,
    peer_ip: ?std.Io.net.IpAddress,
    key: CidKey,
    dead: bool = false,
};

pub const Server = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    fd: std.posix.fd_t,
    creds: *const tls.ServerCredentials,
    handler: Handler,
    alpn: []const u8,
    secret: TokenSecret,
    idle_timeout_ns: u64,
    conns: std.AutoHashMapUnmanaged(CidKey, *ConnRecord) = .empty,
    records: std.ArrayList(*ConnRecord) = .empty,
    rx_buf: [65527]u8 = undefined,
    tx_buf: [65527]u8 = undefined,

    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        address: *const std.Io.net.IpAddress,
        creds: *const tls.ServerCredentials,
        handler: Handler,
        idle_timeout_ns: u64,
        alpn: []const u8,
    ) Error!Server {
        const domain: c_uint = switch (address.*) {
            .ip4 => std.posix.AF.INET,
            .ip6 => std.posix.AF.INET6,
        };
        const fd = libc.socket(domain, @as(c_uint, 2), @as(c_uint, 17));
        if (fd < 0) return Error.SocketFailed;
        errdefer _ = libc.close(fd);
        if (libc.fcntl(fd, std.posix.F.SETFD, @as(c_int, 1)) < 0) return Error.SocketFailed;
        const flags = libc.fcntl(fd, std.posix.F.GETFL, @as(c_int, 0));
        const nonblock: c_int = @bitCast(std.posix.O{ .NONBLOCK = true });
        if (flags < 0 or libc.fcntl(fd, std.posix.F.SETFL, flags | nonblock) < 0) return Error.SocketFailed;
        var bound = ipToStorage(address);
        const bind_len: std.posix.socklen_t = switch (address.*) {
            .ip4 => @sizeOf(std.posix.sockaddr.in),
            .ip6 => @sizeOf(std.posix.sockaddr.in6),
        };
        if (libc.bind(fd, @ptrCast(&bound), bind_len) < 0) return Error.SocketFailed;
        const secret = TokenSecret.generate(io) catch return Error.EntropyUnavailable;
        return .{
            .allocator = allocator,
            .io = io,
            .fd = fd,
            .creds = creds,
            .handler = handler,
            .alpn = alpn,
            .secret = secret,
            .idle_timeout_ns = idle_timeout_ns,
        };
    }

    pub fn deinit(self: *Server) void {
        for (self.records.items) |rec| self.destroyRecord(rec);
        self.records.deinit(self.allocator);
        self.conns.deinit(self.allocator);
        _ = libc.close(self.fd);
    }

    pub fn run(self: *Server, shouldStop: ?*const fn (*anyopaque) bool, stop_ctx: ?*anyopaque) Error!void {
        while (true) {
            if (shouldStop) |f| {
                if (stop_ctx != null and f(stop_ctx.?)) return;
            }
            try self.step();
        }
    }

    pub fn peerOf(self: *const Server, conn: *Connection) ?std.Io.net.IpAddress {
        for (self.records.items) |rec| {
            if (rec.conn == conn) return rec.peer_ip;
        }
        return null;
    }

    fn destroyRecord(self: *Server, rec: *ConnRecord) void {
        if (!rec.conn.close_notified) {
            if (self.handler.onClose) |f| f(self.handler.ptr, rec.conn);
        }
        rec.conn.deinit();
        self.allocator.destroy(rec);
    }

    fn step(self: *Server) Error!void {
        const before = nowNs(self.io);
        var qfd = [1]std.posix.pollfd{.{ .fd = self.fd, .events = std.posix.POLL.IN, .revents = 0 }};
        const pr = libc.poll(qfd[0..1], 1, self.pollTimeoutMs(before));
        if (pr < 0) {
            if (std.c._errno().* == 4) return;
            return Error.PollFailed;
        }
        const now = nowNs(self.io);
        if (pr > 0) {
            const error_flags: i16 = std.posix.POLL.ERR | std.posix.POLL.HUP | std.posix.POLL.NVAL;
            if ((qfd[0].revents & error_flags) != 0) return Error.PollFailed;
            if ((qfd[0].revents & @as(i16, std.posix.POLL.IN)) != 0) {
                var drained: usize = 0;
                while (drained < max_datagrams_per_step) : (drained += 1) {
                    switch (self.readDatagram(now)) {
                        .datagram => {},
                        .would_block => break,
                        .failed => return Error.PollFailed,
                    }
                }
            }
        }
        for (self.records.items) |rec| {
            if (rec.dead) continue;
            if (rec.conn.nextExpiry()) |expiry| {
                if (expiry <= now) {
                    rec.conn.handleExpiry(now) catch {
                        rec.dead = true;
                        continue;
                    };
                }
            }
            if (!rec.dead) self.flushRecord(rec, now);
        }
        self.reap();
    }

    fn pollTimeoutMs(self: *const Server, now: u64) c_int {
        var earliest: ?u64 = null;
        for (self.records.items) |rec| {
            if (rec.dead) continue;
            if (rec.conn.nextExpiry()) |expiry| {
                if (earliest == null or expiry < earliest.?) earliest = expiry;
            }
        }
        const deadline = earliest orelse return 100;
        if (deadline <= now) return 0;
        const diff_ms = (deadline - now) / std.time.ns_per_ms;
        return @intCast(@min(diff_ms, 100));
    }

    fn readDatagram(self: *Server, now: u64) ReadResult {
        while (true) {
            var peer: std.posix.sockaddr.storage = std.mem.zeroes(std.posix.sockaddr.storage);
            var peer_len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.storage);
            const n = libc.recvfrom(self.fd, self.rx_buf[0..].ptr, self.rx_buf.len, 0, @ptrCast(&peer), &peer_len);
            if (n < 0) {
                switch (recvErrorAction(std.c._errno().*)) {
                    .retry => continue,
                    .would_block => return .would_block,
                    .failed => return .failed,
                }
            }
            if (n >= 21) self.onDatagram(self.rx_buf[0..@intCast(n)], &peer, peer_len, now);
            return .datagram;
        }
    }

    fn onDatagram(self: *Server, data: []const u8, peer: *const std.posix.sockaddr.storage, peer_len: std.posix.socklen_t, now: u64) void {
        if (data.len == 0) return;
        if ((data[0] & 0x80) != 0) {
            const ci = connection.parseClientInitial(data) catch return;
            if (ci.version == 0) return;
            if (ci.version != types.Version.v1) {
                if (((data[0] >> 4) & 0x3) == 0) self.sendVersionNegotiation(&ci, peer, peer_len, data.len);
                return;
            }
            if (ci.is_initial and data.len < types.min_initial_datagram_size) return;
            const key = CidKey.init(&ci.dcid);
            if (self.conns.get(key)) |rec| {
                if (!samePeer(rec, peer, peer_len)) return;
                self.feed(rec, data, now);
                return;
            }
            if (!ci.is_initial) return;
            if (ci.token.len == 0) {
                self.sendRetry(&ci, peer, peer_len, data.len, now);
                return;
            }
            const odcid = self.secret.check(ci.token, ci.version, peer, peer_len, &ci.dcid, now) orelse {
                self.sendStatelessClose(&ci, peer, peer_len, data.len);
                return;
            };
            self.createConnection(&ci, odcid, peer, peer_len, data, now);
            return;
        }
        for (self.records.items) |rec| {
            const cid = rec.conn.local_cid.slice();
            if (data.len >= 1 + cid.len and std.mem.eql(u8, data[1..][0..cid.len], cid)) {
                if (!samePeer(rec, peer, peer_len)) return;
                self.feed(rec, data, now);
                return;
            }
        }
    }

    fn createConnection(
        self: *Server,
        ci: *const connection.ClientInitial,
        odcid: types.ConnectionId,
        peer: *const std.posix.sockaddr.storage,
        peer_len: std.posix.socklen_t,
        first: []const u8,
        now: u64,
    ) void {
        if (!admissionAllows(self.records.items.len, self.activeForPeer(peer))) {
            self.sendStatelessClose(ci, peer, peer_len, first.len);
            return;
        }
        const local = ci.dcid;
        const cfg = connection.Config{
            .is_server = true,
            .creds = self.creds,
            .alpn = self.alpn,
            .handler = self.handler,
            .local_cid = local,
            .remote_cid = ci.scid,
            .original_dcid = odcid,
            .initial_dcid = local,
            .retry_scid = local,
            .token = ci.token,
            .version = types.Version.v1,
            .now = now,
            .idle_timeout_ns = self.idle_timeout_ns,
            .max_streams_bidi = MAX_STREAMS_PER_CONN,
            .max_streams_uni = MAX_STREAMS_PER_CONN,
            .max_data = INITIAL_MAX_DATA,
            .max_stream_data_bidi_local = INITIAL_MAX_STREAM_DATA_BIDI,
            .max_stream_data_bidi_remote = INITIAL_MAX_STREAM_DATA_BIDI,
            .max_stream_data_uni = INITIAL_MAX_STREAM_DATA_UNI,
        };
        const conn = Connection.init(self.allocator, cfg) catch return;
        const rec = self.allocator.create(ConnRecord) catch {
            conn.deinit();
            return;
        };
        rec.* = .{
            .conn = conn,
            .peer = peer.*,
            .peer_len = peer_len,
            .peer_ip = ipAddressFromStorage(peer),
            .key = CidKey.init(&local),
        };
        self.conns.put(self.allocator, rec.key, rec) catch {
            self.allocator.destroy(rec);
            conn.deinit();
            return;
        };
        self.records.append(self.allocator, rec) catch {
            _ = self.conns.remove(rec.key);
            self.allocator.destroy(rec);
            conn.deinit();
            return;
        };
        self.feed(rec, first, now);
    }

    fn feed(self: *Server, rec: *ConnRecord, data: []const u8, now: u64) void {
        _ = self;
        rec.conn.receive(data, now) catch |err| {
            if (err == error.OutOfMemory) rec.dead = true;
        };
    }

    fn flushRecord(self: *Server, rec: *ConnRecord, now: u64) void {
        var iterations: usize = 0;
        while (iterations < 256) : (iterations += 1) {
            const n = rec.conn.flush(self.tx_buf[0..], now) catch |err| {
                if (err == error.OutOfMemory) rec.dead = true;
                break;
            };
            const written = n orelse break;
            if (written == 0) break;
            const sent = self.sendRaw(self.tx_buf[0..written], &rec.peer, rec.peer_len);
            if (sent <= 0) break;
        }
    }

    fn reap(self: *Server) void {
        var i: usize = 0;
        while (i < self.records.items.len) {
            const rec = self.records.items[i];
            if (rec.dead or rec.conn.expired) {
                _ = self.conns.remove(rec.key);
                _ = self.records.swapRemove(i);
                self.destroyRecord(rec);
                continue;
            }
            i += 1;
        }
    }

    fn sendRetry(self: *Server, ci: *const connection.ClientInitial, peer: *const std.posix.sockaddr.storage, peer_len: std.posix.socklen_t, datagram_len: usize, now: u64) void {
        var retry_scid: types.ConnectionId = .{};
        retry_scid.len = 18;
        self.io.randomSecure(retry_scid.bytes[0..18]) catch return;
        var token_buf: [256]u8 = undefined;
        const token = self.secret.mint(&token_buf, ci.version, peer, peer_len, &retry_scid, &ci.dcid, now);
        if (token.len == 0) return;
        var out: [256]u8 = undefined;
        const len = encodeRetryPacket(&out, ci.version, ci.scid, retry_scid, ci.dcid, token) catch return;
        self.sendStateless(out[0..len], peer, peer_len, datagram_len);
    }

    fn sendVersionNegotiation(self: *Server, ci: *const connection.ClientInitial, peer: *const std.posix.sockaddr.storage, peer_len: std.posix.socklen_t, datagram_len: usize) void {
        var out: [128]u8 = undefined;
        const len = encodeVersionNegotiation(&out, ci.scid, ci.dcid) catch return;
        self.sendStateless(out[0..len], peer, peer_len, datagram_len);
    }

    fn sendStatelessClose(self: *Server, ci: *const connection.ClientInitial, peer: *const std.posix.sockaddr.storage, peer_len: std.posix.socklen_t, datagram_len: usize) void {
        var scid: types.ConnectionId = .{};
        scid.len = 8;
        self.io.randomSecure(scid.bytes[0..8]) catch return;
        var out: [256]u8 = undefined;
        const len = encodeStatelessClose(&out, ci.version, ci.scid, scid, ci.dcid) catch return;
        self.sendStateless(out[0..len], peer, peer_len, datagram_len);
    }

    fn sendStateless(self: *Server, bytes: []const u8, peer: *const std.posix.sockaddr.storage, peer_len: std.posix.socklen_t, datagram_len: usize) void {
        if (!statelessResponseAllowed(bytes.len, datagram_len)) return;
        _ = libc.sendto(self.fd, bytes.ptr, bytes.len, 0, @ptrCast(peer), peer_len);
    }

    fn sendRaw(self: *Server, bytes: []const u8, peer: *const std.posix.sockaddr.storage, peer_len: std.posix.socklen_t) isize {
        return libc.sendto(self.fd, bytes.ptr, bytes.len, 0, @ptrCast(peer), peer_len);
    }

    fn activeForPeer(self: *const Server, peer: *const std.posix.sockaddr.storage) usize {
        var count: usize = 0;
        for (self.records.items) |rec| {
            if (peerIpEqual(&rec.peer, peer)) count += 1;
        }
        return count;
    }

    fn samePeer(rec: *const ConnRecord, peer: *const std.posix.sockaddr.storage, peer_len: std.posix.socklen_t) bool {
        if (rec.peer_len != peer_len) return false;
        const n: usize = @intCast(peer_len);
        return std.mem.eql(u8, std.mem.asBytes(&rec.peer)[0..n], std.mem.asBytes(peer)[0..n]);
    }

    fn peerIpEqual(a: *const std.posix.sockaddr.storage, b: *const std.posix.sockaddr.storage) bool {
        if (a.family != b.family) return false;
        return switch (a.family) {
            std.posix.AF.INET => blk: {
                const a4: *const std.posix.sockaddr.in = @ptrCast(@alignCast(a));
                const b4: *const std.posix.sockaddr.in = @ptrCast(@alignCast(b));
                break :blk a4.addr == b4.addr;
            },
            std.posix.AF.INET6 => blk: {
                const a6: *const std.posix.sockaddr.in6 = @ptrCast(@alignCast(a));
                const b6: *const std.posix.sockaddr.in6 = @ptrCast(@alignCast(b));
                break :blk std.mem.eql(u8, std.mem.asBytes(&a6.addr), std.mem.asBytes(&b6.addr));
            },
            else => false,
        };
    }
};

fn nowNs(io: std.Io) u64 {
    const ts = std.Io.Timestamp.now(io, .awake).nanoseconds;
    return @intCast(@max(ts, 0));
}

fn ipToStorage(address: *const std.Io.net.IpAddress) std.posix.sockaddr.storage {
    var storage = std.mem.zeroes(std.posix.sockaddr.storage);
    switch (address.*) {
        .ip4 => |ip4| {
            const in: *std.posix.sockaddr.in = @ptrCast(@alignCast(&storage));
            if (@hasField(@TypeOf(in.*), "len")) in.len = @sizeOf(std.posix.sockaddr.in);
            in.family = std.posix.AF.INET;
            in.port = std.mem.nativeToBig(u16, address.getPort());
            in.addr = @bitCast(ip4.bytes);
        },
        .ip6 => |ip6| {
            const in6: *std.posix.sockaddr.in6 = @ptrCast(@alignCast(&storage));
            if (@hasField(@TypeOf(in6.*), "len")) in6.len = @sizeOf(std.posix.sockaddr.in6);
            in6.family = std.posix.AF.INET6;
            in6.port = std.mem.nativeToBig(u16, address.getPort());
            @memcpy(@as(*[16]u8, @ptrCast(&in6.addr)), &ip6.bytes);
        },
    }
    return storage;
}

pub fn ipAddressFromStorage(storage: *const std.posix.sockaddr.storage) ?std.Io.net.IpAddress {
    if (storage.family == std.posix.AF.INET) {
        const in: *const std.posix.sockaddr.in = @ptrCast(@alignCast(storage));
        return .{ .ip4 = .{ .bytes = @bitCast(in.addr), .port = std.mem.bigToNative(u16, in.port) } };
    }
    if (storage.family == std.posix.AF.INET6) {
        const in6: *const std.posix.sockaddr.in6 = @ptrCast(@alignCast(storage));
        const bytes: [16]u8 = @bitCast(in6.addr);
        const mapped_prefix: [12]u8 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
        if (std.mem.eql(u8, bytes[0..12], &mapped_prefix)) {
            var v4: [4]u8 = undefined;
            @memcpy(&v4, bytes[12..16]);
            return .{ .ip4 = .{ .bytes = v4, .port = std.mem.bigToNative(u16, in6.port) } };
        }
        return .{ .ip6 = .{ .bytes = bytes, .port = std.mem.bigToNative(u16, in6.port) } };
    }
    return null;
}

fn testCid(text: []const u8) types.ConnectionId {
    return types.ConnectionId.init(text) catch unreachable;
}

fn testSockaddrV4(last: u8, port: u16) std.posix.sockaddr.storage {
    var storage = std.mem.zeroes(std.posix.sockaddr.storage);
    const in: *std.posix.sockaddr.in = @ptrCast(@alignCast(&storage));
    in.family = std.posix.AF.INET;
    in.port = std.mem.nativeToBig(u16, port);
    in.addr = @bitCast([4]u8{ 127, 0, 0, last });
    return storage;
}

fn testSockaddrV6(address: [16]u8, port: u16, scope: u32) std.posix.sockaddr.storage {
    var storage = std.mem.zeroes(std.posix.sockaddr.storage);
    const in6: *std.posix.sockaddr.in6 = @ptrCast(@alignCast(&storage));
    in6.family = std.posix.AF.INET6;
    in6.port = std.mem.nativeToBig(u16, port);
    in6.scope_id = scope;
    @memcpy(@as(*[16]u8, @ptrCast(&in6.addr)), &address);
    return storage;
}

test "retry token verifies for same ip across port rebind version retry cid and window" {
    const secret = TokenSecret{ .bytes = @splat(7) };
    const peer = testSockaddrV4(1, 5353);
    const rebound = testSockaddrV4(1, 6000);
    const retry_scid = testCid("retrycid0123456789");
    const odcid = testCid("origcid0");
    var buf: [256]u8 = undefined;
    const now: u64 = 100 * std.time.ns_per_s;
    const token = secret.mint(&buf, types.Version.v1, &peer, @sizeOf(std.posix.sockaddr.in), &retry_scid, &odcid, now);
    try std.testing.expectEqual(@as(usize, 4 + 8 + 1 + odcid.len + 1 + retry_scid.len + 1 + 4 + 32), token.len);
    const recovered = secret.check(token, types.Version.v1, &peer, @sizeOf(std.posix.sockaddr.in), &retry_scid, now).?;
    try std.testing.expect(recovered.eql(&odcid));
    try std.testing.expect(secret.check(token, types.Version.v1, &rebound, @sizeOf(std.posix.sockaddr.in), &retry_scid, now) != null);
    try std.testing.expect(secret.check(token, types.Version.v1, &peer, @sizeOf(std.posix.sockaddr.in), &retry_scid, now + 10 * std.time.ns_per_s) != null);
}

test "retry token rejects address version cid time and integrity mismatch" {
    const secret = TokenSecret{ .bytes = @splat(7) };
    const other_secret = TokenSecret{ .bytes = @splat(8) };
    const peer = testSockaddrV4(1, 5353);
    const other_peer = testSockaddrV4(2, 5353);
    const retry_scid = testCid("retrycid0123456789");
    const other_scid = testCid("retrycid0123456788");
    const odcid = testCid("origcid0");
    var buf: [256]u8 = undefined;
    const now: u64 = 100 * std.time.ns_per_s;
    const token = secret.mint(&buf, types.Version.v1, &peer, @sizeOf(std.posix.sockaddr.in), &retry_scid, &odcid, now);
    try std.testing.expect(secret.check(token, types.Version.v1, &peer, @sizeOf(std.posix.sockaddr.in), &retry_scid, now) != null);
    try std.testing.expect(secret.check(token, types.Version.v1, &other_peer, @sizeOf(std.posix.sockaddr.in), &retry_scid, now) == null);
    try std.testing.expect(secret.check(token, types.Version.v1 + 1, &peer, @sizeOf(std.posix.sockaddr.in), &retry_scid, now) == null);
    try std.testing.expect(secret.check(token, types.Version.v1, &peer, @sizeOf(std.posix.sockaddr.in), &other_scid, now) == null);
    try std.testing.expect(secret.check(token, types.Version.v1, &peer, @sizeOf(std.posix.sockaddr.in), &retry_scid, now - 1) == null);
    try std.testing.expect(secret.check(token, types.Version.v1, &peer, @sizeOf(std.posix.sockaddr.in), &retry_scid, now + 10 * std.time.ns_per_s + 1) == null);
    try std.testing.expect(other_secret.check(token, types.Version.v1, &peer, @sizeOf(std.posix.sockaddr.in), &retry_scid, now) == null);
    var tampered: [256]u8 = undefined;
    @memcpy(tampered[0..token.len], token);
    tampered[token.len - 1] ^= 0x01;
    try std.testing.expect(secret.check(tampered[0..token.len], types.Version.v1, &peer, @sizeOf(std.posix.sockaddr.in), &retry_scid, now) == null);
    @memcpy(tampered[0..token.len], token);
    tampered[20] ^= 0x01;
    try std.testing.expect(secret.check(tampered[0..token.len], types.Version.v1, &peer, @sizeOf(std.posix.sockaddr.in), &retry_scid, now) == null);
    var tiny: [4]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), secret.mint(&tiny, types.Version.v1, &peer, @sizeOf(std.posix.sockaddr.in), &retry_scid, &odcid, now).len);
    try std.testing.expect(secret.check(&.{}, types.Version.v1, &peer, @sizeOf(std.posix.sockaddr.in), &retry_scid, now) == null);
}

test "retry token binds ipv6 address without port or scope and rejects other address and family" {
    const secret = TokenSecret{ .bytes = @splat(9) };
    var peer = testSockaddrV6(.{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, 5353, 0);
    var rebound = testSockaddrV6(.{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, 6000, 7);
    const other = testSockaddrV6(.{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 }, 5353, 0);
    var v4 = testSockaddrV4(1, 5353);
    const retry_scid = testCid("retrycid0123456789");
    const odcid = testCid("origcid0");
    var buf: [256]u8 = undefined;
    const now: u64 = 100 * std.time.ns_per_s;
    const token = secret.mint(&buf, types.Version.v1, &peer, @sizeOf(std.posix.sockaddr.in6), &retry_scid, &odcid, now);
    try std.testing.expectEqual(@as(usize, 4 + 8 + 1 + odcid.len + 1 + retry_scid.len + 1 + 16 + 32), token.len);
    try std.testing.expect(secret.check(token, types.Version.v1, &peer, @sizeOf(std.posix.sockaddr.in6), &retry_scid, now) != null);
    try std.testing.expect(secret.check(token, types.Version.v1, &rebound, @sizeOf(std.posix.sockaddr.in6), &retry_scid, now) != null);
    try std.testing.expect(secret.check(token, types.Version.v1, &other, @sizeOf(std.posix.sockaddr.in6), &retry_scid, now) == null);
    try std.testing.expect(secret.check(token, types.Version.v1, &v4, @sizeOf(std.posix.sockaddr.in), &retry_scid, now) == null);
    try std.testing.expectEqual(@as(usize, 0), secret.mint(&buf, types.Version.v1, &v4, @sizeOf(std.posix.sockaddr.in) - 1, &retry_scid, &odcid, now).len);
}

test "retry token rejects every truncation and trailing byte" {
    const secret = TokenSecret{ .bytes = @splat(7) };
    const peer = testSockaddrV4(1, 5353);
    const retry_scid = testCid("retrycid0123456789");
    const odcid = testCid("origcid0");
    var buf: [256]u8 = undefined;
    const now: u64 = 100 * std.time.ns_per_s;
    const token = secret.mint(&buf, types.Version.v1, &peer, @sizeOf(std.posix.sockaddr.in), &retry_scid, &odcid, now);
    try std.testing.expect(token.len > 0);
    var n: usize = 0;
    while (n < token.len) : (n += 1) {
        try std.testing.expect(secret.check(token[0..n], types.Version.v1, &peer, @sizeOf(std.posix.sockaddr.in), &retry_scid, now) == null);
    }
    var extended: [300]u8 = undefined;
    @memcpy(extended[0..token.len], token);
    extended[token.len] = 0;
    try std.testing.expect(secret.check(extended[0 .. token.len + 1], types.Version.v1, &peer, @sizeOf(std.posix.sockaddr.in), &retry_scid, now) == null);
}

test "retry packet carries fields and integrity tag" {
    const client_scid = testCid("client01");
    const retry_scid = testCid("retrycid0123456789");
    const odcid = testCid("origcid0");
    const token = "retry-token-bytes";
    var out: [256]u8 = undefined;
    const len = try encodeRetryPacket(&out, types.Version.v1, client_scid, retry_scid, odcid, token);
    try std.testing.expectEqual(@as(usize, 1 + 4 + 1 + 8 + 1 + 18 + token.len + 16), len);
    try std.testing.expectEqual(@as(u8, 0xf0), out[0]);
    try std.testing.expectEqual(types.Version.v1, std.mem.readInt(u32, out[1..5], .big));
    try std.testing.expectEqual(@as(u8, 8), out[5]);
    try std.testing.expectEqualStrings("client01", out[6..14]);
    try std.testing.expectEqual(@as(u8, 18), out[14]);
    try std.testing.expectEqualStrings("retrycid0123456789", out[15..33]);
    try std.testing.expectEqualStrings(token, out[33 .. 33 + token.len]);
    const tag = try crypto.retryIntegrityTag(odcid.slice(), out[0 .. len - 16]);
    try std.testing.expectEqualSlices(u8, &tag, out[len - 16 .. len]);
    out[20] ^= 0x01;
    const bad_tag = try crypto.retryIntegrityTag(odcid.slice(), out[0 .. len - 16]);
    try std.testing.expect(!std.mem.eql(u8, &tag, &bad_tag));
}

test "version negotiation lists v1 with swapped connection ids" {
    const client_dcid = testCid("clientdc");
    const client_scid = testCid("clientsc");
    var out: [128]u8 = undefined;
    const len = try encodeVersionNegotiation(&out, client_scid, client_dcid);
    try std.testing.expectEqual(@as(usize, 1 + 4 + 1 + 8 + 1 + 8 + 4), len);
    try std.testing.expect((out[0] & 0x80) != 0);
    try std.testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, out[1..5], .big));
    try std.testing.expectEqual(@as(u8, 8), out[5]);
    try std.testing.expectEqualStrings("clientsc", out[6..14]);
    try std.testing.expectEqual(@as(u8, 8), out[14]);
    try std.testing.expectEqualStrings("clientdc", out[15..23]);
    try std.testing.expectEqual(types.Version.v1, std.mem.readInt(u32, out[23..27], .big));
}

test "stateless close decrypts to transport connection close with no error" {
    const initial_dcid = testCid("retrycid");
    const client_scid = testCid("clientsc");
    const server_scid = testCid("srvscid0");
    var out: [256]u8 = undefined;
    const len = try encodeStatelessClose(&out, types.Version.v1, client_scid, server_scid, initial_dcid);
    const secrets = try crypto.deriveInitialSecrets(initial_dcid.slice());
    const keys = try crypto.derivePacketKeys(&secrets.server, .aes_128_gcm_sha256);
    var p: usize = 1;
    try std.testing.expectEqual(types.Version.v1, std.mem.readInt(u32, out[p..][0..4], .big));
    p += 4;
    const dcid_len: usize = out[p];
    p += 1;
    try std.testing.expectEqual(@as(usize, 8), dcid_len);
    try std.testing.expectEqualSlices(u8, client_scid.slice(), out[p .. p + dcid_len]);
    p += dcid_len;
    const scid_len: usize = out[p];
    p += 1;
    try std.testing.expectEqual(@as(usize, 8), scid_len);
    try std.testing.expectEqualSlices(u8, server_scid.slice(), out[p .. p + scid_len]);
    p += scid_len;
    const token_len = try varint.decodeAt(out[0..len], &p);
    try std.testing.expectEqual(@as(u64, 0), token_len);
    const pkt_len = try varint.decodeAt(out[0..len], &p);
    try std.testing.expectEqual(@as(u64, 24), pkt_len);
    const pn_offset = p;
    const sample: [16]u8 = out[pn_offset + 4 ..][0..16].*;
    const mask = try crypto.headerProtectionMask(&keys, &sample);
    const first = out[0] ^ (mask[0] & 0x0f);
    try std.testing.expectEqual(@as(u8, 0xc3), first);
    var header: [64]u8 = undefined;
    @memcpy(header[0..pn_offset], out[0..pn_offset]);
    header[0] = first;
    for (0..4) |i| header[pn_offset + i] = out[pn_offset + i] ^ mask[1 + i];
    var plain: [64]u8 = undefined;
    const plain_len = try crypto.decryptPayload(&keys, 0, header[0 .. pn_offset + 4], out[pn_offset + 4 .. len], &plain);
    var pos: usize = 0;
    const f = try frame.decode(plain[0..plain_len], &pos);
    const cc = f.connection_close;
    try std.testing.expectEqual(@as(u64, 0), cc.error_code);
    try std.testing.expectEqual(@as(?u64, 0), cc.frame_type);
    try std.testing.expect(!cc.is_application);
}

test "admission and amplification caps" {
    try std.testing.expect(admissionAllows(0, 0));
    try std.testing.expect(admissionAllows(31, 3));
    try std.testing.expect(!admissionAllows(32, 0));
    try std.testing.expect(!admissionAllows(0, 4));
    try std.testing.expect(!admissionAllows(32, 4));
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

var test_noop_ctx: u8 = 0;

fn testNoopStream(ptr: *anyopaque, conn: *Connection, event: StreamEvent) void {
    _ = ptr;
    _ = conn;
    _ = event;
}

fn testCredentials(tmp: *std.testing.TmpDir) !tls.ServerCredentials {
    const io = std.Io.Threaded.global_single_threaded.io();
    try tmp.dir.writeFile(io, .{ .sub_path = "cert.pem", .data = test_cert_pem });
    try tmp.dir.writeFile(io, .{ .sub_path = "key.pem", .data = test_key_pem });
    var cert_buf: [std.fs.max_path_bytes]u8 = undefined;
    var key_buf: [std.fs.max_path_bytes]u8 = undefined;
    const cert_len = try tmp.dir.realPathFile(io, "cert.pem", &cert_buf);
    const key_len = try tmp.dir.realPathFile(io, "key.pem", &key_buf);
    return tls.ServerCredentials.load(cert_buf[0..cert_len], key_buf[0..key_len]);
}

const BoundAddr = struct {
    storage: std.posix.sockaddr.storage,
    len: std.posix.socklen_t,
};

fn socketBoundAddr(fd: std.posix.fd_t) !BoundAddr {
    var storage = std.mem.zeroes(std.posix.sockaddr.storage);
    var len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.storage);
    if (libc.getsockname(fd, @ptrCast(&storage), &len) < 0) return error.TestUnexpectedResult;
    return .{ .storage = storage, .len = len };
}

const TestUdp = struct {
    fd: std.posix.fd_t,
    addr: std.posix.sockaddr.storage,
    addr_len: std.posix.socklen_t,

    fn open() !TestUdp {
        const fd = libc.socket(std.posix.AF.INET, @as(c_uint, 2), @as(c_uint, 17));
        if (fd < 0) return error.TestUnexpectedResult;
        errdefer _ = libc.close(fd);
        var address = std.mem.zeroes(std.posix.sockaddr.storage);
        const in: *std.posix.sockaddr.in = @ptrCast(@alignCast(&address));
        in.family = std.posix.AF.INET;
        in.port = 0;
        in.addr = @bitCast([4]u8{ 127, 0, 0, 1 });
        if (libc.bind(fd, @ptrCast(&address), @sizeOf(std.posix.sockaddr.in)) < 0) return error.TestUnexpectedResult;
        const flags = libc.fcntl(fd, std.posix.F.GETFL, @as(c_int, 0));
        const nonblock: c_int = @bitCast(std.posix.O{ .NONBLOCK = true });
        if (flags < 0 or libc.fcntl(fd, std.posix.F.SETFL, flags | nonblock) < 0) return error.TestUnexpectedResult;
        const bound = try socketBoundAddr(fd);
        return .{ .fd = fd, .addr = bound.storage, .addr_len = bound.len };
    }

    fn close(self: *TestUdp) void {
        _ = libc.close(self.fd);
    }
};

const TestServer = struct {
    tmp: std.testing.TmpDir,
    creds: tls.ServerCredentials,
    srv: Server,
    client: TestUdp,
    server_addr: std.posix.sockaddr.storage,
    server_addr_len: std.posix.socklen_t,

    fn init() !TestServer {
        var tmp = std.testing.tmpDir(.{});
        errdefer tmp.cleanup();
        var creds = try testCredentials(&tmp);
        errdefer creds.deinit();
        var client = try TestUdp.open();
        errdefer client.close();
        var address = std.Io.net.IpAddress{ .ip4 = .loopback(0) };
        const handler = Handler{ .ptr = @ptrCast(&test_noop_ctx), .onStream = &testNoopStream };
        const io = std.Io.Threaded.global_single_threaded.io();
        var srv = try Server.init(std.testing.allocator, io, &address, &creds, handler, 30 * std.time.ns_per_s, "doq");
        errdefer srv.deinit();
        const bound = try socketBoundAddr(srv.fd);
        return .{
            .tmp = tmp,
            .creds = creds,
            .srv = srv,
            .client = client,
            .server_addr = bound.storage,
            .server_addr_len = bound.len,
        };
    }

    fn deinit(self: *TestServer) void {
        self.srv.deinit();
        self.client.close();
        self.creds.deinit();
        self.tmp.cleanup();
    }

    fn sendRaw(self: *TestServer, bytes: []const u8) !void {
        const n = libc.sendto(self.client.fd, bytes.ptr, bytes.len, 0, @ptrCast(&self.server_addr), self.server_addr_len);
        if (n < 0 or @as(usize, @intCast(n)) != bytes.len) return error.TestUnexpectedResult;
    }

    fn recvOne(self: *TestServer, out: []u8, timeout_ms: c_int) !?usize {
        var qfd = [1]std.posix.pollfd{.{ .fd = self.client.fd, .events = std.posix.POLL.IN, .revents = 0 }};
        const pr = libc.poll(qfd[0..1], 1, timeout_ms);
        if (pr < 0) return error.TestUnexpectedResult;
        if (pr == 0) return null;
        const n = libc.recvfrom(self.client.fd, out.ptr, out.len, 0, null, null);
        if (n < 0) {
            const err = std.c._errno().*;
            if (err == 11 or err == 35) return null;
            return error.TestUnexpectedResult;
        }
        return @intCast(n);
    }

    fn drainCount(self: *TestServer, out: []u8, first_timeout_ms: c_int) !usize {
        var count: usize = 0;
        while (true) {
            const got = try self.recvOne(out, if (count == 0) first_timeout_ms else 0);
            if (got == null) return count;
            count += 1;
        }
    }
};

fn buildInitialPacket(
    out: []u8,
    key_dcid: types.ConnectionId,
    dcid: types.ConnectionId,
    scid: types.ConnectionId,
    token: []const u8,
    payload: []const u8,
) !usize {
    const secrets = try crypto.deriveInitialSecrets(key_dcid.slice());
    const keys = try crypto.derivePacketKeys(&secrets.client, .aes_128_gcm_sha256);
    var plain: [1200]u8 = @splat(0);
    @memcpy(plain[0..payload.len], payload);
    var pos: usize = 0;
    out[pos] = 0xc3;
    pos += 1;
    std.mem.writeInt(u32, out[pos..][0..4], types.Version.v1, .big);
    pos += 4;
    out[pos] = dcid.len;
    pos += 1;
    @memcpy(out[pos..][0..dcid.slice().len], dcid.slice());
    pos += dcid.slice().len;
    out[pos] = scid.len;
    pos += 1;
    @memcpy(out[pos..][0..scid.slice().len], scid.slice());
    pos += scid.slice().len;
    pos += try varint.encode(out[pos..], token.len);
    @memcpy(out[pos..][0..token.len], token);
    pos += token.len;
    const length = 4 + plain.len + 16;
    pos += try varint.encode(out[pos..], length);
    const pn_offset = pos;
    std.mem.writeInt(u32, out[pos..][0..4], 0, .big);
    pos += 4;
    const tagged_len = try crypto.encryptPayload(&keys, 0, out[0..pos], &plain, out[pos..]);
    const total = pos + tagged_len;
    const sample: [16]u8 = out[pn_offset + 4 ..][0..16].*;
    const mask = try crypto.headerProtectionMask(&keys, &sample);
    out[0] ^= mask[0] & 0x0f;
    for (0..4) |i| out[pn_offset + i] ^= mask[1 + i];
    return total;
}

fn buildShortPacket(out: []u8, dcid: types.ConnectionId, keys: *const crypto.PacketKeys, payload: []const u8) !usize {
    out[0] = 0x43;
    var pos: usize = 1;
    @memcpy(out[pos..][0..dcid.slice().len], dcid.slice());
    pos += dcid.slice().len;
    const pn_offset = pos;
    std.mem.writeInt(u32, out[pos..][0..4], 0, .big);
    pos += 4;
    const tagged_len = try crypto.encryptPayload(keys, 0, out[0..pos], payload, out[pos..]);
    const total = pos + tagged_len;
    const sample: [16]u8 = out[pn_offset + 4 ..][0..16].*;
    const mask = try crypto.headerProtectionMask(keys, &sample);
    out[0] ^= mask[0] & 0x1f;
    for (0..4) |i| out[pn_offset + i] ^= mask[1 + i];
    return total;
}

fn decryptServerInitial(packet: []const u8, key_dcid: types.ConnectionId, plain_out: []u8) !usize {
    if (packet.len < 7 or (packet[0] & 0x80) == 0) return error.TestUnexpectedResult;
    var p: usize = 1;
    if (std.mem.readInt(u32, packet[p..][0..4], .big) != types.Version.v1) return error.TestUnexpectedResult;
    p += 4;
    const dcid_len: usize = packet[p];
    p += 1 + dcid_len;
    const scid_len: usize = packet[p];
    p += 1 + scid_len;
    const token_len = try varint.decodeAt(packet, &p);
    p += @intCast(token_len);
    const length = try varint.decodeAt(packet, &p);
    const packet_end = p + @as(usize, @intCast(length));
    if (packet_end > packet.len) return error.TestUnexpectedResult;
    const pn_offset = p;
    const secrets = try crypto.deriveInitialSecrets(key_dcid.slice());
    const keys = try crypto.derivePacketKeys(&secrets.server, .aes_128_gcm_sha256);
    const sample: [16]u8 = packet[pn_offset + 4 ..][0..16].*;
    const mask = try crypto.headerProtectionMask(&keys, &sample);
    const first = packet[0] ^ (mask[0] & 0x0f);
    const pn_len: usize = @as(usize, first & 0x03) + 1;
    var header: [128]u8 = undefined;
    @memcpy(header[0..pn_offset], packet[0..pn_offset]);
    header[0] = first;
    var pn: u64 = 0;
    for (0..pn_len) |i| {
        const b = packet[pn_offset + i] ^ mask[1 + i];
        header[pn_offset + i] = b;
        pn = (pn << 8) | b;
    }
    return crypto.decryptPayload(&keys, pn, header[0 .. pn_offset + pn_len], packet[pn_offset + pn_len .. packet_end], plain_out);
}

fn expectCloseFrame(plain: []const u8) !void {
    var pos: usize = 0;
    const f = try frame.decode(plain, &pos);
    const cc = f.connection_close;
    try std.testing.expectEqual(@as(u64, 0), cc.error_code);
    try std.testing.expect(!cc.is_application);
}

test "server decrypts post-retry initial with retry scid keys and responds" {
    var h = try TestServer.init();
    defer h.deinit();
    const now = nowNs(h.srv.io);
    const odcid = testCid("origcid0");
    const retry_scid = testCid("retrycid0123456789");
    const client_scid = testCid("clientsc");
    try std.testing.expect(!odcid.eql(&retry_scid));
    var token_buf: [256]u8 = undefined;
    const token = h.srv.secret.mint(&token_buf, types.Version.v1, &h.client.addr, h.client.addr_len, &retry_scid, &odcid, now);
    try std.testing.expect(token.len > 0);
    var pkt: [1500]u8 = undefined;
    const plen = try buildInitialPacket(&pkt, retry_scid, retry_scid, client_scid, token, &.{0x01});
    try h.sendRaw(pkt[0..plen]);
    try h.srv.step();
    try std.testing.expectEqual(@as(usize, 1), h.srv.records.items.len);
    const rec = h.srv.records.items[0];
    try std.testing.expect(rec.conn.original_dcid.eql(&odcid));
    try std.testing.expect(rec.conn.retry_scid.?.eql(&retry_scid));
    try std.testing.expect(rec.conn.local_cid.eql(&retry_scid));
    try std.testing.expect(rec.conn.remote_cid.eql(&client_scid));
    var response: [1500]u8 = undefined;
    const rlen = (try h.recvOne(&response, 200)) orelse return error.TestUnexpectedResult;
    try std.testing.expect(rlen >= 1);
    try std.testing.expectEqual(@as(u8, 8), response[5]);
    try std.testing.expectEqualSlices(u8, client_scid.slice(), response[6..14]);
    var plain: [1400]u8 = undefined;
    const dec_len = try decryptServerInitial(response[0..rlen], retry_scid, &plain);
    var pos: usize = 0;
    const f = try frame.decode(plain[0..dec_len], &pos);
    try std.testing.expect(f == .ack);
    var wrong_plain: [1400]u8 = undefined;
    if (decryptServerInitial(response[0..rlen], odcid, &wrong_plain)) |_| {
        return error.TestUnexpectedResult;
    } else |err| {
        try std.testing.expect(err == error.InvalidFrame or err == error.DecryptionFailed);
    }
}

test "server accepts post-retry initial header prefix beyond 128 bytes" {
    var h = try TestServer.init();
    defer h.deinit();
    const now = nowNs(h.srv.io);
    const odcid = testCid("origcid01234567890");
    const retry_scid = testCid("retrycid0123456789");
    const client_scid = testCid("clientscid0123456789");
    try std.testing.expectEqual(@as(u8, 18), odcid.len);
    try std.testing.expectEqual(@as(u8, 18), retry_scid.len);
    try std.testing.expectEqual(@as(u8, 20), client_scid.len);
    var token_buf: [256]u8 = undefined;
    const token = h.srv.secret.mint(&token_buf, types.Version.v1, &h.client.addr, h.client.addr_len, &retry_scid, &odcid, now);
    try std.testing.expectEqual(@as(usize, 87), token.len);
    var pkt: [1500]u8 = undefined;
    const plen = try buildInitialPacket(&pkt, retry_scid, retry_scid, client_scid, token, &.{0x01});
    var off: usize = 5;
    const dcid_len: usize = pkt[off];
    off += 1 + dcid_len;
    const scid_len: usize = pkt[off];
    off += 1 + scid_len;
    const tok_len = try varint.decodeAt(pkt[0..plen], &off);
    off += @intCast(tok_len);
    _ = try varint.decodeAt(pkt[0..plen], &off);
    try std.testing.expect(off > 128);
    try h.sendRaw(pkt[0..plen]);
    try h.srv.step();
    try std.testing.expectEqual(@as(usize, 1), h.srv.records.items.len);
    const rec = h.srv.records.items[0];
    try std.testing.expect(rec.conn.original_dcid.eql(&odcid));
    try std.testing.expect(rec.conn.retry_scid.?.eql(&retry_scid));
    try std.testing.expect(rec.conn.local_cid.eql(&retry_scid));
    try std.testing.expect(rec.conn.remote_cid.eql(&client_scid));
    var response: [1500]u8 = undefined;
    const rlen = (try h.recvOne(&response, 200)) orelse return error.TestUnexpectedResult;
    var plain: [1400]u8 = undefined;
    const dec_len = try decryptServerInitial(response[0..rlen], retry_scid, &plain);
    var pos: usize = 0;
    const f = try frame.decode(plain[0..dec_len], &pos);
    try std.testing.expect(f == .ack);
}

test "onDatagram admission caps send stateless close protected with packet dcid" {
    var h = try TestServer.init();
    defer h.deinit();
    defer {
        for (h.srv.records.items) |rec| h.srv.allocator.destroy(rec);
        h.srv.records.clearRetainingCapacity();
    }
    const now = nowNs(h.srv.io);
    const dummy_cid = testCid("dummycid");
    const dummy_key = CidKey.init(&dummy_cid);
    var last: u8 = 1;
    while (last <= MAX_CONNECTIONS_PER_SOURCE) : (last += 1) {
        const rec = try h.srv.allocator.create(ConnRecord);
        rec.* = .{
            .conn = undefined,
            .peer = h.client.addr,
            .peer_len = h.client.addr_len,
            .peer_ip = ipAddressFromStorage(&h.client.addr),
            .key = dummy_key,
        };
        try h.srv.records.append(h.srv.allocator, rec);
    }
    const odcid = testCid("origcid0");
    const retry_scid = testCid("retrycid0123456789");
    const client_scid = testCid("clientsc");
    var token_buf: [256]u8 = undefined;
    const token = h.srv.secret.mint(&token_buf, types.Version.v1, &h.client.addr, h.client.addr_len, &retry_scid, &odcid, now);
    try std.testing.expect(token.len > 0);
    var pkt: [1500]u8 = undefined;
    const plen = try buildInitialPacket(&pkt, retry_scid, retry_scid, client_scid, token, &.{0x01});
    h.srv.onDatagram(pkt[0..plen], &h.client.addr, h.client.addr_len, now);
    try std.testing.expectEqual(@as(usize, MAX_CONNECTIONS_PER_SOURCE), h.srv.records.items.len);
    var response: [1500]u8 = undefined;
    const rlen = (try h.recvOne(&response, 200)) orelse return error.TestUnexpectedResult;
    var plain: [1400]u8 = undefined;
    const dec_len = try decryptServerInitial(response[0..rlen], retry_scid, &plain);
    try expectCloseFrame(plain[0..dec_len]);
    for (h.srv.records.items) |rec| h.srv.allocator.destroy(rec);
    h.srv.records.clearRetainingCapacity();
    var i: usize = 0;
    while (i < MAX_CONNECTIONS) : (i += 1) {
        const rec = try h.srv.allocator.create(ConnRecord);
        const peer_addr = testSockaddrV4(@intCast(2 + (i % 200)), 5000);
        rec.* = .{
            .conn = undefined,
            .peer = peer_addr,
            .peer_len = @sizeOf(std.posix.sockaddr.in),
            .peer_ip = ipAddressFromStorage(&rec.peer),
            .key = dummy_key,
        };
        try h.srv.records.append(h.srv.allocator, rec);
    }
    const odcid2 = testCid("origcid2");
    const retry_scid2 = testCid("retrycid0123456788");
    var tok2_buf: [256]u8 = undefined;
    const token2 = h.srv.secret.mint(&tok2_buf, types.Version.v1, &h.client.addr, h.client.addr_len, &retry_scid2, &odcid2, now);
    var pkt2: [1500]u8 = undefined;
    const plen2 = try buildInitialPacket(&pkt2, retry_scid2, retry_scid2, client_scid, token2, &.{0x01});
    h.srv.onDatagram(pkt2[0..plen2], &h.client.addr, h.client.addr_len, now);
    try std.testing.expectEqual(@as(usize, MAX_CONNECTIONS), h.srv.records.items.len);
    const rlen2 = (try h.recvOne(&response, 200)) orelse return error.TestUnexpectedResult;
    const dec_len2 = try decryptServerInitial(response[0..rlen2], retry_scid2, &plain);
    try expectCloseFrame(plain[0..dec_len2]);
}

test "version negotiation answers only long header initial" {
    var h = try TestServer.init();
    defer h.deinit();
    const now = nowNs(h.srv.io);
    var packet: [23]u8 = @splat(0);
    packet[0] = 0xd0;
    std.mem.writeInt(u32, packet[1..5], 0x00000002, .big);
    packet[5] = 8;
    @memcpy(packet[6..14], "clientdc");
    packet[14] = 8;
    @memcpy(packet[15..23], "clientsc");
    h.srv.onDatagram(&packet, &h.client.addr, h.client.addr_len, now);
    var response: [256]u8 = undefined;
    try std.testing.expect((try h.recvOne(&response, 50)) == null);
    packet[0] = 0xc0;
    h.srv.onDatagram(&packet, &h.client.addr, h.client.addr_len, now);
    const rlen = (try h.recvOne(&response, 100)) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(usize, 27), rlen);
    try std.testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, response[1..5], .big));
}

test "onDatagram drops short initial and closes bad token without a record" {
    var h = try TestServer.init();
    defer h.deinit();
    const now = nowNs(h.srv.io);
    var short: [100]u8 = @splat(0);
    short[0] = 0xc0;
    std.mem.writeInt(u32, short[1..5], types.Version.v1, .big);
    short[5] = 8;
    @memcpy(short[6..14], "clientdc");
    short[14] = 8;
    @memcpy(short[15..23], "clientsc");
    short[23] = 0;
    short[24] = 17;
    h.srv.onDatagram(&short, &h.client.addr, h.client.addr_len, now);
    var response: [1500]u8 = undefined;
    try std.testing.expect((try h.recvOne(&response, 50)) == null);
    try std.testing.expectEqual(@as(usize, 0), h.srv.records.items.len);
    const retry_scid = testCid("retrycid0123456789");
    const client_scid = testCid("clientsc");
    var pkt: [1500]u8 = undefined;
    const plen = try buildInitialPacket(&pkt, retry_scid, retry_scid, client_scid, "bogus-token", &.{0x01});
    h.srv.onDatagram(pkt[0..plen], &h.client.addr, h.client.addr_len, now);
    try std.testing.expectEqual(@as(usize, 0), h.srv.records.items.len);
    const rlen = (try h.recvOne(&response, 200)) orelse return error.TestUnexpectedResult;
    var plain: [1400]u8 = undefined;
    const dec_len = try decryptServerInitial(response[0..rlen], retry_scid, &plain);
    try expectCloseFrame(plain[0..dec_len]);
}

test "onDatagram routes existing connection by peer and short header cid" {
    var h = try TestServer.init();
    defer h.deinit();
    const now = nowNs(h.srv.io);
    const odcid = testCid("origcid0");
    const retry_scid = testCid("retrycid0123456789");
    const client_scid = testCid("clientsc");
    var token_buf: [256]u8 = undefined;
    const token = h.srv.secret.mint(&token_buf, types.Version.v1, &h.client.addr, h.client.addr_len, &retry_scid, &odcid, now);
    var initial: [1500]u8 = undefined;
    const ilen = try buildInitialPacket(&initial, retry_scid, retry_scid, client_scid, token, &.{0x01});
    h.srv.onDatagram(initial[0..ilen], &h.client.addr, h.client.addr_len, now);
    try std.testing.expectEqual(@as(usize, 1), h.srv.records.items.len);
    const rec = h.srv.records.items[0];
    const app_secrets = try crypto.deriveInitialSecrets(testCid("appsecret").slice());
    const app_keys = try crypto.derivePacketKeys(&app_secrets.client, .aes_128_gcm_sha256);
    rec.conn.keys[2].rx = app_keys;
    rec.conn.spaces[2].ack_needed = false;
    const wrong_peer = testSockaddrV4(9, 6000);
    var short: [256]u8 = undefined;
    const slen = try buildShortPacket(&short, retry_scid, &app_keys, &.{0x01});
    h.srv.onDatagram(short[0..slen], &wrong_peer, @sizeOf(std.posix.sockaddr.in), now);
    try std.testing.expect(!rec.conn.spaces[2].ack_needed);
    h.srv.onDatagram(initial[0..ilen], &wrong_peer, @sizeOf(std.posix.sockaddr.in), now);
    try std.testing.expectEqual(@as(usize, 1), h.srv.records.items.len);
    try std.testing.expect(!rec.conn.spaces[2].ack_needed);
    const wrong_cid = testCid("wrongcid");
    const wrong_len = try buildShortPacket(&short, wrong_cid, &app_keys, &.{0x01});
    h.srv.onDatagram(short[0..wrong_len], &h.client.addr, h.client.addr_len, now);
    try std.testing.expect(!rec.conn.spaces[2].ack_needed);
    const right_len = try buildShortPacket(&short, retry_scid, &app_keys, &.{0x01});
    h.srv.onDatagram(short[0..right_len], &h.client.addr, h.client.addr_len, now);
    try std.testing.expect(rec.conn.spaces[2].ack_needed);
}

test "server stateless responses respect three times trigger limit before validation" {
    var h = try TestServer.init();
    defer h.deinit();
    var bytes: [200]u8 = @splat(0xab);
    h.srv.sendStateless(bytes[0..80], &h.client.addr, h.client.addr_len, 20);
    var response: [256]u8 = undefined;
    try std.testing.expect((try h.recvOne(&response, 50)) == null);
    h.srv.sendStateless(bytes[0..60], &h.client.addr, h.client.addr_len, 20);
    const rlen = (try h.recvOne(&response, 100)) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(usize, 60), rlen);
    try std.testing.expect(statelessResponseAllowed(60, 20));
    try std.testing.expect(!statelessResponseAllowed(61, 20));
}

test "step drains at most 64 datagrams and flushes before next poll" {
    var h = try TestServer.init();
    defer h.deinit();
    var packet: [23]u8 = @splat(0);
    packet[0] = 0xc0;
    std.mem.writeInt(u32, packet[1..5], 0x00000002, .big);
    packet[5] = 8;
    @memcpy(packet[6..14], "clientdc");
    packet[14] = 8;
    @memcpy(packet[15..23], "clientsc");
    var sent: usize = 0;
    while (sent < 70) : (sent += 1) try h.sendRaw(&packet);
    try h.srv.step();
    var response: [256]u8 = undefined;
    const first = try h.drainCount(&response, 200);
    try std.testing.expectEqual(@as(usize, 64), first);
    try h.srv.step();
    const second = try h.drainCount(&response, 200);
    try std.testing.expectEqual(@as(usize, 6), second);
}

test "step reports poll error on invalid descriptor instead of spinning" {
    var h = try TestServer.init();
    defer {
        h.srv.fd = -1;
        h.deinit();
    }
    _ = libc.close(h.srv.fd);
    try std.testing.expectError(Error.PollFailed, h.srv.step());
}

test "recv error classification distinguishes interrupt would block and failure" {
    try std.testing.expectEqual(RecvAction.retry, recvErrorAction(4));
    try std.testing.expectEqual(RecvAction.would_block, recvErrorAction(11));
    try std.testing.expectEqual(RecvAction.would_block, recvErrorAction(35));
    try std.testing.expectEqual(RecvAction.failed, recvErrorAction(104));
}
