pub const gnutls_session_t = ?*opaque {};
pub const gnutls_certificate_credentials_t = ?*opaque {};
pub const gnutls_buffer_t = ?*opaque {};

pub const gnutls_datum_t = extern struct {
    data: ?[*]u8,
    size: c_uint,
};

pub const gnutls_record_encryption_level_t = c_int;
pub const gnutls_handshake_description_t = c_int;
pub const gnutls_alert_level_t = c_int;
pub const gnutls_alert_description_t = c_int;
pub const gnutls_cipher_algorithm_t = c_int;
pub const gnutls_credentials_type_t = c_int;
pub const gnutls_x509_crt_fmt_t = c_int;
pub const gnutls_ext_parse_type_t = c_int;
pub const gnutls_rnd_level_t = c_int;
pub const gnutls_ext_priv_data_t = ?*anyopaque;

pub const GNUTLS_SERVER: c_uint = 1;
pub const GNUTLS_CRD_CERTIFICATE: gnutls_credentials_type_t = 1;
pub const GNUTLS_X509_FMT_PEM: gnutls_x509_crt_fmt_t = 1;
pub const GNUTLS_ALPN_MANDATORY: c_uint = 1;
pub const GNUTLS_ALPN_SERVER_PRECEDENCE: c_uint = 1 << 1;
pub const GNUTLS_RND_RANDOM: gnutls_rnd_level_t = 1;

pub const GNUTLS_ENCRYPTION_LEVEL_INITIAL: gnutls_record_encryption_level_t = 0;
pub const GNUTLS_ENCRYPTION_LEVEL_EARLY: gnutls_record_encryption_level_t = 1;
pub const GNUTLS_ENCRYPTION_LEVEL_HANDSHAKE: gnutls_record_encryption_level_t = 2;
pub const GNUTLS_ENCRYPTION_LEVEL_APPLICATION: gnutls_record_encryption_level_t = 3;

pub const GNUTLS_HANDSHAKE_CHANGE_CIPHER_SPEC: gnutls_handshake_description_t = 254;

pub const GNUTLS_EXT_FLAG_CLIENT_HELLO: c_uint = 1 << 1;
pub const GNUTLS_EXT_FLAG_EE: c_uint = 1 << 4;
pub const GNUTLS_EXT_FLAG_TLS: c_uint = 1 << 7;
pub const GNUTLS_EXT_TLS: gnutls_ext_parse_type_t = 2;

pub const GNUTLS_CIPHER_AES_128_GCM: gnutls_cipher_algorithm_t = 10;
pub const GNUTLS_CIPHER_AES_256_GCM: gnutls_cipher_algorithm_t = 11;
pub const GNUTLS_CIPHER_CHACHA20_POLY1305: gnutls_cipher_algorithm_t = 23;

pub const GNUTLS_E_AGAIN: c_int = -28;
pub const GNUTLS_E_INTERRUPTED: c_int = -52;

pub const GNUTLS_A_CLOSE_NOTIFY: gnutls_alert_description_t = 0;
pub const GNUTLS_A_NO_APPLICATION_PROTOCOL: gnutls_alert_description_t = 120;

pub const HandshakeSecretFunc = *const fn (
    session: gnutls_session_t,
    level: gnutls_record_encryption_level_t,
    secret_read: ?*const anyopaque,
    secret_write: ?*const anyopaque,
    secret_size: usize,
) callconv(.c) c_int;

pub const HandshakeReadFunc = *const fn (
    session: gnutls_session_t,
    level: gnutls_record_encryption_level_t,
    htype: gnutls_handshake_description_t,
    data: ?*const anyopaque,
    data_size: usize,
) callconv(.c) c_int;

pub const AlertReadFunc = *const fn (
    session: gnutls_session_t,
    level: gnutls_record_encryption_level_t,
    alert_level: gnutls_alert_level_t,
    alert_desc: gnutls_alert_description_t,
) callconv(.c) c_int;

pub const ExtRecvFunc = *const fn (
    session: gnutls_session_t,
    data: ?[*]const u8,
    len: usize,
) callconv(.c) c_int;

pub const ExtSendFunc = *const fn (
    session: gnutls_session_t,
    extdata: gnutls_buffer_t,
) callconv(.c) c_int;

pub const ExtDeinitDataFunc = *const fn (data: gnutls_ext_priv_data_t) callconv(.c) void;

pub const ExtPackFunc = *const fn (
    data: gnutls_ext_priv_data_t,
    packed_data: gnutls_buffer_t,
) callconv(.c) c_int;

pub const ExtUnpackFunc = *const fn (
    packed_data: gnutls_buffer_t,
    data: ?*gnutls_ext_priv_data_t,
) callconv(.c) c_int;

pub extern "c" fn gnutls_init(session: ?*gnutls_session_t, flags: c_uint) callconv(.c) c_int;
pub extern "c" fn gnutls_deinit(session: gnutls_session_t) callconv(.c) void;
pub extern "c" fn gnutls_priority_set_direct(session: gnutls_session_t, priorities: [*:0]const u8, err_pos: ?*?[*:0]const u8) callconv(.c) c_int;
pub extern "c" fn gnutls_credentials_set(session: gnutls_session_t, cred_type: gnutls_credentials_type_t, cred: ?*anyopaque) callconv(.c) c_int;
pub extern "c" fn gnutls_certificate_allocate_credentials(res: ?*gnutls_certificate_credentials_t) callconv(.c) c_int;
pub extern "c" fn gnutls_certificate_free_credentials(sc: gnutls_certificate_credentials_t) callconv(.c) void;
pub extern "c" fn gnutls_certificate_set_x509_key_file(res: gnutls_certificate_credentials_t, certfile: [*:0]const u8, keyfile: [*:0]const u8, ftype: gnutls_x509_crt_fmt_t) callconv(.c) c_int;
pub extern "c" fn gnutls_alpn_set_protocols(session: gnutls_session_t, protocols: [*c]const gnutls_datum_t, protocols_size: c_uint, flags: c_uint) callconv(.c) c_int;
pub extern "c" fn gnutls_alpn_get_selected_protocol(session: gnutls_session_t, protocol: ?*gnutls_datum_t) callconv(.c) c_int;
pub extern "c" fn gnutls_session_set_ptr(session: gnutls_session_t, ptr: ?*anyopaque) callconv(.c) void;
pub extern "c" fn gnutls_session_get_ptr(session: gnutls_session_t) callconv(.c) ?*anyopaque;
pub extern "c" fn gnutls_handshake(session: gnutls_session_t) callconv(.c) c_int;
pub extern "c" fn gnutls_handshake_write(session: gnutls_session_t, level: gnutls_record_encryption_level_t, data: ?*const anyopaque, data_size: usize) callconv(.c) c_int;
pub extern "c" fn gnutls_alert_send_appropriate(session: gnutls_session_t, err: c_int) callconv(.c) c_int;
pub extern "c" fn gnutls_handshake_set_secret_function(session: gnutls_session_t, func: ?HandshakeSecretFunc) callconv(.c) void;
pub extern "c" fn gnutls_handshake_set_read_function(session: gnutls_session_t, func: ?HandshakeReadFunc) callconv(.c) void;
pub extern "c" fn gnutls_alert_set_read_function(session: gnutls_session_t, func: ?AlertReadFunc) callconv(.c) void;
pub extern "c" fn gnutls_session_ext_register(session: gnutls_session_t, name: [*:0]const u8, ext_type: c_int, parse_point: gnutls_ext_parse_type_t, recv_func: ?ExtRecvFunc, send_func: ?ExtSendFunc, deinit_func: ?ExtDeinitDataFunc, pack_func: ?ExtPackFunc, unpack_func: ?ExtUnpackFunc, flags: c_uint) callconv(.c) c_int;
pub extern "c" fn gnutls_buffer_append_data(buffer: gnutls_buffer_t, data: ?*const anyopaque, data_size: usize) callconv(.c) c_int;
pub extern "c" fn gnutls_cipher_get(session: gnutls_session_t) callconv(.c) gnutls_cipher_algorithm_t;
pub extern "c" fn gnutls_rnd(level: gnutls_rnd_level_t, data: ?*anyopaque, len: usize) callconv(.c) c_int;
pub extern "c" fn gnutls_check_version(req_version: ?[*:0]const u8) callconv(.c) ?[*:0]const u8;
