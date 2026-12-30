const std = @import("std");
const abi = @import("gnutls_abi.zig");
const types = @import("types.zig");

pub const Error = error{
    CredentialsFailed,
    IdentityFailed,
    SessionFailed,
    PriorityFailed,
    AlpnFailed,
    TlsConfigFailed,
    HandshakeFailed,
    UnsupportedCipher,
    BufferTooSmall,
    TransportParamsTooLarge,
    OutOfMemory,
};

pub const Cipher = enum {
    aes_128_gcm,
    aes_256_gcm,
    chacha20_poly1305,
    unsupported,
};

pub const ServerCredentials = struct {
    creds: abi.gnutls_certificate_credentials_t,

    pub fn load(cert_path: []const u8, key_path: []const u8) Error!ServerCredentials {
        var creds: abi.gnutls_certificate_credentials_t = null;
        if (abi.gnutls_certificate_allocate_credentials(&creds) != 0) return Error.CredentialsFailed;
        errdefer abi.gnutls_certificate_free_credentials(creds);
        const cert_c = toCString(cert_path) catch return Error.IdentityFailed;
        defer std.heap.page_allocator.free(cert_c);
        const key_c = toCString(key_path) catch return Error.IdentityFailed;
        defer std.heap.page_allocator.free(key_c);
        if (abi.gnutls_certificate_set_x509_key_file(creds, cert_c.ptr, key_c.ptr, abi.GNUTLS_X509_FMT_PEM) != 0) {
            return Error.IdentityFailed;
        }
        return .{ .creds = creds };
    }

    pub fn deinit(self: *ServerCredentials) void {
        abi.gnutls_certificate_free_credentials(self.creds);
        self.creds = null;
    }
};

pub const Host = struct {
    ptr: *anyopaque,
    onCryptoData: *const fn (ptr: *anyopaque, level: types.EncryptionLevel, data: []const u8) bool,
    onSecret: *const fn (ptr: *anyopaque, level: types.EncryptionLevel, rx: ?[]const u8, tx: ?[]const u8) bool,
    onRemoteTransportParams: *const fn (ptr: *anyopaque, params: []const u8) bool,
    onAlert: *const fn (ptr: *anyopaque, alert: u8) void,
};

const transport_params_ext_type: c_int = 57;
const max_transport_params = 256;
const max_alpn_len = 8;
const ext_name: [*:0]const u8 = "QUIC Transport Parameters";
const priority_string: [*:0]const u8 = "%DISABLE_TLS13_COMPAT_MODE:NORMAL:-VERS-ALL:+VERS-TLS1.3:-CIPHER-ALL:+AES-128-GCM:+AES-256-GCM:+CHACHA20-POLY1305:-GROUP-ALL:+GROUP-X25519:+GROUP-SECP256R1:+GROUP-SECP384R1:+GROUP-SECP521R1";

pub const TlsSession = struct {
    allocator: std.mem.Allocator,
    session: abi.gnutls_session_t,
    host: Host,
    local_params: [max_transport_params]u8,
    local_params_len: usize,
    handshake_complete: bool,
    accepted_alert: ?u8,
    failed: bool,

    pub fn init(allocator: std.mem.Allocator, creds: *const ServerCredentials, alpn: []const u8, host: Host, local_params: []const u8) Error!*TlsSession {
        if (alpn.len == 0 or alpn.len > max_alpn_len) return Error.AlpnFailed;
        if (local_params.len > max_transport_params) return Error.TransportParamsTooLarge;
        if (creds.creds == null) return Error.CredentialsFailed;

        const self = allocator.create(TlsSession) catch return Error.OutOfMemory;
        errdefer allocator.destroy(self);

        self.* = .{
            .allocator = allocator,
            .session = null,
            .host = host,
            .local_params = @splat(0),
            .local_params_len = 0,
            .handshake_complete = false,
            .accepted_alert = null,
            .failed = false,
        };
        if (local_params.len > 0) @memcpy(self.local_params[0..local_params.len], local_params);
        self.local_params_len = local_params.len;

        var session: abi.gnutls_session_t = null;
        if (abi.gnutls_init(&session, abi.GNUTLS_SERVER) != 0) return Error.SessionFailed;
        errdefer abi.gnutls_deinit(session);

        if (abi.gnutls_priority_set_direct(session, priority_string, null) != 0) return Error.PriorityFailed;

        const raw_cred = creds.creds.?;
        const cred_ptr: *anyopaque = @ptrCast(raw_cred);
        if (abi.gnutls_credentials_set(session, abi.GNUTLS_CRD_CERTIFICATE, cred_ptr) != 0) return Error.SessionFailed;

        var alpn_buf: [max_alpn_len]u8 = undefined;
        @memcpy(alpn_buf[0..alpn.len], alpn);
        var protocol = abi.gnutls_datum_t{ .data = alpn_buf[0..].ptr, .size = @intCast(alpn.len) };
        if (abi.gnutls_alpn_set_protocols(session, &protocol, 1, abi.GNUTLS_ALPN_MANDATORY | abi.GNUTLS_ALPN_SERVER_PRECEDENCE) != 0) {
            return Error.AlpnFailed;
        }

        const self_ptr: *anyopaque = @ptrCast(self);
        abi.gnutls_session_set_ptr(session, self_ptr);
        abi.gnutls_handshake_set_secret_function(session, &secretCallback);
        abi.gnutls_handshake_set_read_function(session, &readCallback);
        abi.gnutls_alert_set_read_function(session, &alertCallback);
        const ext_rv = abi.gnutls_session_ext_register(
            session,
            ext_name,
            transport_params_ext_type,
            abi.GNUTLS_EXT_TLS,
            &transportParamsRecvCallback,
            &transportParamsSendCallback,
            null,
            null,
            null,
            abi.GNUTLS_EXT_FLAG_TLS | abi.GNUTLS_EXT_FLAG_CLIENT_HELLO | abi.GNUTLS_EXT_FLAG_EE,
        );
        if (ext_rv != 0) return Error.TlsConfigFailed;

        self.session = session;
        return self;
    }

    pub fn deinit(self: *TlsSession) void {
        if (self.session) |session| abi.gnutls_deinit(session);
        const allocator = self.allocator;
        allocator.destroy(self);
    }

    pub fn feedHandshake(self: *TlsSession, level: types.EncryptionLevel, data: []const u8) Error!void {
        if (self.failed) return Error.HandshakeFailed;
        const session = self.session orelse return Error.HandshakeFailed;
        if (data.len > 0) {
            const data_ptr: *const anyopaque = @ptrCast(data.ptr);
            const rv = abi.gnutls_handshake_write(session, toGnutlsLevel(level), data_ptr, data.len);
            if (!try self.processHandshakeStep(session, rv)) return;
        }
        if (!self.handshake_complete) {
            const rv = abi.gnutls_handshake(session);
            if (try self.processHandshakeStep(session, rv)) self.handshake_complete = true;
        }
    }

    pub fn selectedAlpn(self: *TlsSession, out: []u8) ?[]const u8 {
        const session = self.session orelse return null;
        var protocol: abi.gnutls_datum_t = .{ .data = null, .size = 0 };
        if (abi.gnutls_alpn_get_selected_protocol(session, &protocol) != 0) return null;
        const size: usize = @intCast(protocol.size);
        if (size == 0) return null;
        const data = protocol.data orelse return null;
        if (size > out.len) return null;
        @memcpy(out[0..size], data[0..size]);
        return out[0..size];
    }

    pub fn cipher(self: *TlsSession) Cipher {
        const session = self.session orelse return .unsupported;
        return mapCipher(abi.gnutls_cipher_get(session));
    }

    pub fn isComplete(self: *const TlsSession) bool {
        return self.handshake_complete;
    }

    pub fn localParams(self: *const TlsSession) []const u8 {
        return self.local_params[0..self.local_params_len];
    }

    fn processHandshakeStep(self: *TlsSession, session: abi.gnutls_session_t, rv: c_int) Error!bool {
        switch (classifyHandshakeResult(rv)) {
            .ok => return true,
            .retry => return false,
            .failed => {
                _ = self.fail(session, rv);
                return Error.HandshakeFailed;
            },
        }
    }

    fn fail(self: *TlsSession, session: abi.gnutls_session_t, rv: c_int) bool {
        if (self.failed) return false;
        self.failed = true;
        _ = abi.gnutls_alert_send_appropriate(session, rv);
        return true;
    }
};

fn toGnutlsLevel(level: types.EncryptionLevel) abi.gnutls_record_encryption_level_t {
    return switch (level) {
        .initial => abi.GNUTLS_ENCRYPTION_LEVEL_INITIAL,
        .handshake => abi.GNUTLS_ENCRYPTION_LEVEL_HANDSHAKE,
        .application => abi.GNUTLS_ENCRYPTION_LEVEL_APPLICATION,
    };
}

const HandshakeResult = enum {
    ok,
    retry,
    failed,
};

fn classifyHandshakeResult(rv: c_int) HandshakeResult {
    if (rv == 0) return .ok;
    if (rv == abi.GNUTLS_E_AGAIN or rv == abi.GNUTLS_E_INTERRUPTED) return .retry;
    return .failed;
}

fn mapLevel(raw: abi.gnutls_record_encryption_level_t) ?types.EncryptionLevel {
    if (raw == abi.GNUTLS_ENCRYPTION_LEVEL_INITIAL) return .initial;
    if (raw == abi.GNUTLS_ENCRYPTION_LEVEL_HANDSHAKE) return .handshake;
    if (raw == abi.GNUTLS_ENCRYPTION_LEVEL_APPLICATION) return .application;
    return null;
}

fn mapAlert(alert_desc: abi.gnutls_alert_description_t) u8 {
    if (alert_desc < 0 or alert_desc > 255) return 255;
    return @intCast(alert_desc);
}

fn mapCipher(raw: abi.gnutls_cipher_algorithm_t) Cipher {
    return switch (raw) {
        abi.GNUTLS_CIPHER_AES_128_GCM => .aes_128_gcm,
        abi.GNUTLS_CIPHER_AES_256_GCM => .aes_256_gcm,
        abi.GNUTLS_CIPHER_CHACHA20_POLY1305 => .chacha20_poly1305,
        else => .unsupported,
    };
}

fn toCString(text: []const u8) ![:0]const u8 {
    const buf = try std.heap.page_allocator.alloc(u8, text.len + 1);
    @memcpy(buf[0..text.len], text);
    buf[text.len] = 0;
    return buf[0..text.len :0];
}

fn sessionContext(session: abi.gnutls_session_t) ?*TlsSession {
    const raw = abi.gnutls_session_get_ptr(session) orelse return null;
    const ctx: *TlsSession = @ptrCast(@alignCast(raw));
    return ctx;
}

fn sliceFromOpaque(ptr: ?*const anyopaque, len: usize) ?[]const u8 {
    const p = ptr orelse return null;
    return @as([*]const u8, @ptrCast(p))[0..len];
}

fn dataSlice(ptr: ?*const anyopaque, len: usize) ?[]const u8 {
    if (len == 0) return &.{};
    return sliceFromOpaque(ptr, len);
}

fn secretCallback(
    session: abi.gnutls_session_t,
    raw_level: abi.gnutls_record_encryption_level_t,
    secret_read: ?*const anyopaque,
    secret_write: ?*const anyopaque,
    secret_size: usize,
) callconv(.c) c_int {
    const self = sessionContext(session) orelse return -1;
    const level = mapLevel(raw_level) orelse return -1;
    const rx = sliceFromOpaque(secret_read, secret_size);
    const tx = sliceFromOpaque(secret_write, secret_size);
    if (!self.host.onSecret(self.host.ptr, level, rx, tx)) return -1;
    return 0;
}

fn readCallback(
    session: abi.gnutls_session_t,
    raw_level: abi.gnutls_record_encryption_level_t,
    htype: abi.gnutls_handshake_description_t,
    data: ?*const anyopaque,
    data_size: usize,
) callconv(.c) c_int {
    if (htype == abi.GNUTLS_HANDSHAKE_CHANGE_CIPHER_SPEC) return 0;
    const self = sessionContext(session) orelse return -1;
    const level = mapLevel(raw_level) orelse return -1;
    const bytes = dataSlice(data, data_size) orelse return -1;
    if (!self.host.onCryptoData(self.host.ptr, level, bytes)) return -1;
    return 0;
}

fn alertCallback(
    session: abi.gnutls_session_t,
    raw_level: abi.gnutls_record_encryption_level_t,
    alert_level: abi.gnutls_alert_level_t,
    alert_desc: abi.gnutls_alert_description_t,
) callconv(.c) c_int {
    _ = raw_level;
    _ = alert_level;
    const self = sessionContext(session) orelse return -1;
    const alert = mapAlert(alert_desc);
    self.accepted_alert = alert;
    self.host.onAlert(self.host.ptr, alert);
    return 0;
}

fn transportParamsRecvCallback(
    session: abi.gnutls_session_t,
    data: ?[*]const u8,
    len: usize,
) callconv(.c) c_int {
    const self = sessionContext(session) orelse return -1;
    if (len > max_transport_params) return -1;
    const raw: ?*const anyopaque = if (data) |p| @ptrCast(p) else null;
    const bytes = dataSlice(raw, len) orelse return -1;
    if (!self.host.onRemoteTransportParams(self.host.ptr, bytes)) return -1;
    return 0;
}

fn transportParamsSendCallback(
    session: abi.gnutls_session_t,
    extdata: abi.gnutls_buffer_t,
) callconv(.c) c_int {
    const self = sessionContext(session) orelse return -1;
    const params = self.localParams();
    const ptr: *const anyopaque = @ptrCast(params.ptr);
    if (abi.gnutls_buffer_append_data(extdata, ptr, params.len) != 0) return -1;
    return 0;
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

const RecordingHost = struct {
    accept: bool = true,
    crypto_calls: usize = 0,
    crypto_level: ?types.EncryptionLevel = null,
    crypto_data: []const u8 = &.{},
    secret_calls: usize = 0,
    secret_level: ?types.EncryptionLevel = null,
    secret_rx: ?[]const u8 = null,
    secret_tx: ?[]const u8 = null,
    remote_params_calls: usize = 0,
    remote_params: []const u8 = &.{},
    alert_calls: usize = 0,
    alert: ?u8 = null,

    fn host(self: *RecordingHost) Host {
        return .{
            .ptr = @ptrCast(self),
            .onCryptoData = &RecordingHost.onCryptoData,
            .onSecret = &RecordingHost.onSecret,
            .onRemoteTransportParams = &RecordingHost.onRemoteTransportParams,
            .onAlert = &RecordingHost.onAlert,
        };
    }

    fn onCryptoData(ptr: *anyopaque, level: types.EncryptionLevel, data: []const u8) bool {
        const self: *RecordingHost = @ptrCast(@alignCast(ptr));
        self.crypto_calls += 1;
        self.crypto_level = level;
        self.crypto_data = data;
        return self.accept;
    }

    fn onSecret(ptr: *anyopaque, level: types.EncryptionLevel, rx: ?[]const u8, tx: ?[]const u8) bool {
        const self: *RecordingHost = @ptrCast(@alignCast(ptr));
        self.secret_calls += 1;
        self.secret_level = level;
        self.secret_rx = rx;
        self.secret_tx = tx;
        return self.accept;
    }

    fn onRemoteTransportParams(ptr: *anyopaque, params: []const u8) bool {
        const self: *RecordingHost = @ptrCast(@alignCast(ptr));
        self.remote_params_calls += 1;
        self.remote_params = params;
        return self.accept;
    }

    fn onAlert(ptr: *anyopaque, alert: u8) void {
        const self: *RecordingHost = @ptrCast(@alignCast(ptr));
        self.alert_calls += 1;
        self.alert = alert;
    }
};

fn testCredentials(tmp: *std.testing.TmpDir) !ServerCredentials {
    const io = std.Io.Threaded.global_single_threaded.io();
    try tmp.dir.writeFile(io, .{ .sub_path = "cert.pem", .data = test_cert_pem });
    try tmp.dir.writeFile(io, .{ .sub_path = "key.pem", .data = test_key_pem });
    var cert_buf: [std.fs.max_path_bytes]u8 = undefined;
    var key_buf: [std.fs.max_path_bytes]u8 = undefined;
    const cert_len = try tmp.dir.realPathFile(io, "cert.pem", &cert_buf);
    const key_len = try tmp.dir.realPathFile(io, "key.pem", &key_buf);
    return ServerCredentials.load(cert_buf[0..cert_len], key_buf[0..key_len]);
}

const TestSetup = struct {
    tmp: std.testing.TmpDir,
    creds: ServerCredentials,
    tls: *TlsSession,

    fn init(allocator: std.mem.Allocator, rec: *RecordingHost, local_params: []const u8) !TestSetup {
        var tmp = std.testing.tmpDir(.{});
        errdefer tmp.cleanup();
        var creds = try testCredentials(&tmp);
        errdefer creds.deinit();
        const tls = try TlsSession.init(allocator, &creds, "doq", rec.host(), local_params);
        return .{ .tmp = tmp, .creds = creds, .tls = tls };
    }

    fn deinit(self: *TestSetup) void {
        self.tls.deinit();
        self.creds.deinit();
        self.tmp.cleanup();
    }
};

test "mapping helpers map levels alerts and ciphers" {
    try std.testing.expectEqual(@as(abi.gnutls_record_encryption_level_t, 0), abi.GNUTLS_ENCRYPTION_LEVEL_INITIAL);
    try std.testing.expectEqual(@as(abi.gnutls_record_encryption_level_t, 1), abi.GNUTLS_ENCRYPTION_LEVEL_EARLY);
    try std.testing.expectEqual(@as(abi.gnutls_record_encryption_level_t, 2), abi.GNUTLS_ENCRYPTION_LEVEL_HANDSHAKE);
    try std.testing.expectEqual(@as(abi.gnutls_record_encryption_level_t, 3), abi.GNUTLS_ENCRYPTION_LEVEL_APPLICATION);
    try std.testing.expectEqual(@as(abi.gnutls_handshake_description_t, 254), abi.GNUTLS_HANDSHAKE_CHANGE_CIPHER_SPEC);
    try std.testing.expectEqual(@as(abi.gnutls_cipher_algorithm_t, 10), abi.GNUTLS_CIPHER_AES_128_GCM);
    try std.testing.expectEqual(@as(abi.gnutls_cipher_algorithm_t, 11), abi.GNUTLS_CIPHER_AES_256_GCM);
    try std.testing.expectEqual(@as(abi.gnutls_cipher_algorithm_t, 23), abi.GNUTLS_CIPHER_CHACHA20_POLY1305);
    try std.testing.expectEqual(@as(abi.gnutls_alert_description_t, 0), abi.GNUTLS_A_CLOSE_NOTIFY);
    try std.testing.expectEqual(@as(abi.gnutls_alert_description_t, 120), abi.GNUTLS_A_NO_APPLICATION_PROTOCOL);
    try std.testing.expectEqual(@as(c_int, -28), abi.GNUTLS_E_AGAIN);
    try std.testing.expectEqual(@as(c_int, -52), abi.GNUTLS_E_INTERRUPTED);
    try std.testing.expectEqual(types.EncryptionLevel.initial, mapLevel(0).?);
    try std.testing.expectEqual(types.EncryptionLevel.handshake, mapLevel(2).?);
    try std.testing.expectEqual(types.EncryptionLevel.application, mapLevel(3).?);
    try std.testing.expect(mapLevel(1) == null);
    try std.testing.expect(mapLevel(99) == null);
    try std.testing.expectEqual(@as(abi.gnutls_record_encryption_level_t, 0), toGnutlsLevel(.initial));
    try std.testing.expectEqual(@as(abi.gnutls_record_encryption_level_t, 2), toGnutlsLevel(.handshake));
    try std.testing.expectEqual(@as(abi.gnutls_record_encryption_level_t, 3), toGnutlsLevel(.application));
    try std.testing.expectEqual(@as(u8, 120), mapAlert(120));
    try std.testing.expectEqual(@as(u8, 0), mapAlert(0));
    try std.testing.expectEqual(Cipher.aes_128_gcm, mapCipher(10));
    try std.testing.expectEqual(Cipher.aes_256_gcm, mapCipher(11));
    try std.testing.expectEqual(Cipher.chacha20_poly1305, mapCipher(23));
    try std.testing.expectEqual(Cipher.unsupported, mapCipher(0));
    try std.testing.expectEqual(Cipher.unsupported, mapCipher(19));
}

test "bad credential paths return IdentityFailed" {
    const result = ServerCredentials.load("/nonexistent/cert.pem", "/nonexistent/key.pem");
    try std.testing.expectError(Error.IdentityFailed, result);
}

test "init loads identity and validates alpn and transport params" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var creds = try testCredentials(&tmp);
    defer creds.deinit();
    var rec = RecordingHost{};
    const host = rec.host();

    try std.testing.expectError(Error.AlpnFailed, TlsSession.init(std.testing.allocator, &creds, "123456789", host, ""));
    try std.testing.expectError(Error.AlpnFailed, TlsSession.init(std.testing.allocator, &creds, "", host, ""));
    const too_big_params: [max_transport_params + 1]u8 = @splat(0);
    try std.testing.expectError(Error.TransportParamsTooLarge, TlsSession.init(std.testing.allocator, &creds, "doq", host, &too_big_params));

    const params = [_]u8{ 0x01, 0x02 };
    const tls = try TlsSession.init(std.testing.allocator, &creds, "doq", host, &params);
    defer tls.deinit();
    const other = try TlsSession.init(std.testing.allocator, &creds, "doq", host, &params);
    defer other.deinit();
    try std.testing.expect(tls != other);
    try std.testing.expectEqual(@as(?*anyopaque, @ptrCast(tls)), abi.gnutls_session_get_ptr(tls.session));
    try std.testing.expectEqual(@as(?*anyopaque, @ptrCast(other)), abi.gnutls_session_get_ptr(other.session));
    try std.testing.expect(!tls.isComplete());
    try std.testing.expect(tls.accepted_alert == null);
    try std.testing.expectEqualSlices(u8, &params, tls.localParams());
    var out: [max_alpn_len]u8 = undefined;
    try std.testing.expect(tls.selectedAlpn(&out) == null);
}

test "gnutls links and reports version" {
    const version = abi.gnutls_check_version("3.8.0") orelse return error.GnutlsTooOld;
    try std.testing.expect(std.mem.span(version).len > 0);
    var random: [16]u8 = undefined;
    const data: *anyopaque = @ptrCast(&random);
    try std.testing.expectEqual(@as(c_int, 0), abi.gnutls_rnd(abi.GNUTLS_RND_RANDOM, data, random.len));
}

test "priority string omits unimplemented AES-128-CCM" {
    const priority = std.mem.span(priority_string);
    try std.testing.expect(std.mem.indexOf(u8, priority, "+AES-128-CCM") == null);
    try std.testing.expect(std.mem.indexOf(u8, priority, "+AES-128-GCM") != null);
}

test "mapAlert saturates out-of-range descriptions" {
    try std.testing.expectEqual(@as(u8, 255), mapAlert(-1));
    try std.testing.expectEqual(@as(u8, 255), mapAlert(255));
    try std.testing.expectEqual(@as(u8, 255), mapAlert(256));
}

test "secret callback maps levels and forwards rx tx or null" {
    var rec = RecordingHost{};
    var setup = try TestSetup.init(std.testing.allocator, &rec, "");
    defer setup.deinit();
    const tls = setup.tls;

    const rx = [_]u8{ 1, 2, 3, 4 };
    const tx = [_]u8{ 5, 6, 7, 8 };
    const rx_ptr: *const anyopaque = @ptrCast(&rx);
    const tx_ptr: *const anyopaque = @ptrCast(&tx);

    try std.testing.expectEqual(@as(c_int, 0), secretCallback(tls.session, 0, rx_ptr, tx_ptr, rx.len));
    try std.testing.expectEqual(@as(usize, 1), rec.secret_calls);
    try std.testing.expectEqual(types.EncryptionLevel.initial, rec.secret_level.?);
    try std.testing.expectEqualSlices(u8, &rx, rec.secret_rx.?);
    try std.testing.expectEqualSlices(u8, &tx, rec.secret_tx.?);

    try std.testing.expectEqual(@as(c_int, 0), secretCallback(tls.session, 2, rx_ptr, tx_ptr, rx.len));
    try std.testing.expectEqual(types.EncryptionLevel.handshake, rec.secret_level.?);

    try std.testing.expectEqual(@as(c_int, 0), secretCallback(tls.session, 3, rx_ptr, tx_ptr, rx.len));
    try std.testing.expectEqual(types.EncryptionLevel.application, rec.secret_level.?);
    try std.testing.expectEqual(@as(usize, 3), rec.secret_calls);

    try std.testing.expectEqual(@as(c_int, -1), secretCallback(tls.session, 1, rx_ptr, tx_ptr, rx.len));
    try std.testing.expectEqual(@as(usize, 3), rec.secret_calls);
    try std.testing.expectEqual(@as(c_int, -1), secretCallback(tls.session, 99, rx_ptr, tx_ptr, rx.len));
    try std.testing.expectEqual(@as(usize, 3), rec.secret_calls);

    try std.testing.expectEqual(@as(c_int, 0), secretCallback(tls.session, 2, null, tx_ptr, rx.len));
    try std.testing.expect(rec.secret_rx == null);
    try std.testing.expectEqualSlices(u8, &tx, rec.secret_tx.?);

    try std.testing.expectEqual(@as(c_int, 0), secretCallback(tls.session, 2, rx_ptr, null, rx.len));
    try std.testing.expectEqualSlices(u8, &rx, rec.secret_rx.?);
    try std.testing.expect(rec.secret_tx == null);

    try std.testing.expectEqual(@as(c_int, 0), secretCallback(tls.session, 2, null, null, 0));
    try std.testing.expect(rec.secret_rx == null);
    try std.testing.expect(rec.secret_tx == null);

    rec.accept = false;
    try std.testing.expectEqual(@as(c_int, -1), secretCallback(tls.session, 2, rx_ptr, tx_ptr, rx.len));
}

test "read callback skips change cipher spec and forwards handshake data" {
    var rec = RecordingHost{};
    var setup = try TestSetup.init(std.testing.allocator, &rec, "");
    defer setup.deinit();
    const tls = setup.tls;

    try std.testing.expectEqual(@as(c_int, 0), readCallback(tls.session, 2, abi.GNUTLS_HANDSHAKE_CHANGE_CIPHER_SPEC, null, 4));
    try std.testing.expectEqual(@as(usize, 0), rec.crypto_calls);

    const data = [_]u8{ 'c', 'h', '1' };
    try std.testing.expectEqual(@as(c_int, 0), readCallback(tls.session, 2, 1, @ptrCast(&data), data.len));
    try std.testing.expectEqual(@as(usize, 1), rec.crypto_calls);
    try std.testing.expectEqual(types.EncryptionLevel.handshake, rec.crypto_level.?);
    try std.testing.expectEqualSlices(u8, &data, rec.crypto_data);

    try std.testing.expectEqual(@as(c_int, 0), readCallback(tls.session, 2, 1, null, 0));
    try std.testing.expectEqual(@as(usize, 2), rec.crypto_calls);
    try std.testing.expectEqual(@as(usize, 0), rec.crypto_data.len);

    try std.testing.expectEqual(@as(c_int, -1), readCallback(tls.session, 2, 1, null, 3));
    try std.testing.expectEqual(@as(usize, 2), rec.crypto_calls);

    try std.testing.expectEqual(@as(c_int, -1), readCallback(tls.session, 1, 1, @ptrCast(&data), data.len));
    try std.testing.expectEqual(@as(usize, 2), rec.crypto_calls);

    rec.accept = false;
    try std.testing.expectEqual(@as(c_int, -1), readCallback(tls.session, 2, 1, @ptrCast(&data), data.len));
}

test "alert callback records accepted alert and notifies host" {
    var rec = RecordingHost{};
    var setup = try TestSetup.init(std.testing.allocator, &rec, "");
    defer setup.deinit();
    const tls = setup.tls;

    try std.testing.expect(tls.accepted_alert == null);
    try std.testing.expectEqual(@as(c_int, 0), alertCallback(tls.session, 3, 2, 120));
    try std.testing.expectEqual(@as(?u8, 120), tls.accepted_alert);
    try std.testing.expectEqual(@as(usize, 1), rec.alert_calls);
    try std.testing.expectEqual(@as(?u8, 120), rec.alert);

    try std.testing.expectEqual(@as(c_int, 0), alertCallback(tls.session, 3, 2, 300));
    try std.testing.expectEqual(@as(?u8, 255), tls.accepted_alert);
    try std.testing.expectEqual(@as(usize, 2), rec.alert_calls);
    try std.testing.expectEqual(@as(?u8, 255), rec.alert);
}

test "transport params recv rejects oversized and forwards host" {
    var rec = RecordingHost{};
    var setup = try TestSetup.init(std.testing.allocator, &rec, "");
    defer setup.deinit();
    const tls = setup.tls;

    var oversized: [max_transport_params + 1]u8 = @splat(0xAB);
    try std.testing.expectEqual(@as(c_int, -1), transportParamsRecvCallback(tls.session, &oversized, oversized.len));
    try std.testing.expectEqual(@as(usize, 0), rec.remote_params_calls);

    const params = [_]u8{ 1, 2, 3 };
    try std.testing.expectEqual(@as(c_int, 0), transportParamsRecvCallback(tls.session, &params, params.len));
    try std.testing.expectEqual(@as(usize, 1), rec.remote_params_calls);
    try std.testing.expectEqualSlices(u8, &params, rec.remote_params);

    try std.testing.expectEqual(@as(c_int, 0), transportParamsRecvCallback(tls.session, null, 0));
    try std.testing.expectEqual(@as(usize, 2), rec.remote_params_calls);
    try std.testing.expectEqual(@as(usize, 0), rec.remote_params.len);

    rec.accept = false;
    try std.testing.expectEqual(@as(c_int, -1), transportParamsRecvCallback(tls.session, &params, params.len));
}

test "local params accessor stores init parameters" {
    var rec = RecordingHost{};
    var params: [max_transport_params]u8 = undefined;
    for (&params, 0..) |*byte, index| byte.* = @intCast(index & 0xff);
    var setup = try TestSetup.init(std.testing.allocator, &rec, &params);
    defer setup.deinit();
    try std.testing.expectEqualSlices(u8, &params, setup.tls.localParams());

    var empty_rec = RecordingHost{};
    var empty_setup = try TestSetup.init(std.testing.allocator, &empty_rec, "");
    defer empty_setup.deinit();
    try std.testing.expectEqual(@as(usize, 0), empty_setup.tls.localParams().len);
}

test "handshake result classification treats only again and interrupted as retry" {
    try std.testing.expectEqual(HandshakeResult.ok, classifyHandshakeResult(0));
    try std.testing.expectEqual(HandshakeResult.retry, classifyHandshakeResult(-28));
    try std.testing.expectEqual(HandshakeResult.retry, classifyHandshakeResult(-52));
    try std.testing.expectEqual(HandshakeResult.retry, classifyHandshakeResult(abi.GNUTLS_E_AGAIN));
    try std.testing.expectEqual(HandshakeResult.retry, classifyHandshakeResult(abi.GNUTLS_E_INTERRUPTED));
    try std.testing.expectEqual(HandshakeResult.failed, classifyHandshakeResult(-37));
    try std.testing.expectEqual(HandshakeResult.failed, classifyHandshakeResult(-50));
    try std.testing.expectEqual(HandshakeResult.failed, classifyHandshakeResult(1));
}

test "handshake step retries and fails once with alert" {
    var rec = RecordingHost{};
    var setup = try TestSetup.init(std.testing.allocator, &rec, "");
    defer setup.deinit();
    const tls = setup.tls;

    try std.testing.expect(!(try tls.processHandshakeStep(tls.session, abi.GNUTLS_E_AGAIN)));
    try std.testing.expect(!tls.failed);
    try std.testing.expect(!(try tls.processHandshakeStep(tls.session, abi.GNUTLS_E_INTERRUPTED)));
    try std.testing.expect(!tls.failed);
    try std.testing.expect(try tls.processHandshakeStep(tls.session, 0));
    try std.testing.expect(!tls.failed);

    try std.testing.expectError(Error.HandshakeFailed, tls.processHandshakeStep(tls.session, -50));
    try std.testing.expect(tls.failed);
    try std.testing.expect(!tls.fail(tls.session, -50));
    try std.testing.expectError(Error.HandshakeFailed, tls.feedHandshake(.initial, ""));
}
