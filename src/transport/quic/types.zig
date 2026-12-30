const std = @import("std");

pub const max_varint: u64 = (1 << 62) - 1;
pub const max_udp_payload_size = 65527;
pub const min_initial_datagram_size = 1200;
pub const max_cid_len = 20;

pub const Version = struct {
    pub const v1: u32 = 0x00000001;
};

pub const EncryptionLevel = enum {
    initial,
    handshake,
    application,
};

pub const PacketNumberSpace = enum(u2) {
    initial,
    handshake,
    application,
};

pub const TransportError = enum(u64) {
    no_error = 0x00,
    internal_error = 0x01,
    connection_refused = 0x02,
    flow_control_error = 0x03,
    stream_limit_error = 0x04,
    stream_state_error = 0x05,
    final_size_error = 0x06,
    frame_encoding_error = 0x07,
    transport_parameter_error = 0x08,
    connection_id_limit_error = 0x09,
    protocol_violation = 0x0a,
    invalid_token = 0x0b,
    application_error = 0x0c,
    crypto_buffer_exceeded = 0x0d,
    key_update_error = 0x0e,
    aead_limit_reached = 0x0f,
    no_viable_path = 0x10,
    _,
};

pub const Error = error{
    Truncated,
    InvalidVarint,
    FrameEncodingError,
    InvalidFrame,
    UnsupportedFrame,
    StreamIdError,
};

pub const ConnectionId = struct {
    bytes: [max_cid_len]u8 = @splat(0),
    len: u8 = 0,

    pub fn init(data: []const u8) Error!ConnectionId {
        if (data.len > max_cid_len) return error.InvalidFrame;
        var cid = ConnectionId{};
        cid.len = @intCast(data.len);
        @memcpy(cid.bytes[0..data.len], data);
        return cid;
    }

    pub fn slice(self: *const ConnectionId) []const u8 {
        const n: usize = @min(@as(usize, self.len), max_cid_len);
        return self.bytes[0..n];
    }

    pub fn eql(self: *const ConnectionId, other: *const ConnectionId) bool {
        return self.len == other.len and std.mem.eql(u8, self.slice(), other.slice());
    }
};

pub const StatelessResetToken = [16]u8;

test "connection id validation equality and truncation" {
    const raw = "0123456789abcdefghij";
    const cid = try ConnectionId.init(raw);
    try std.testing.expectEqual(@as(u8, 20), cid.len);
    try std.testing.expectEqualSlices(u8, raw, cid.slice());
    const same = try ConnectionId.init(raw);
    try std.testing.expect(cid.eql(&same));
    const empty = try ConnectionId.init("");
    try std.testing.expectEqual(@as(usize, 0), empty.slice().len);
    try std.testing.expect(!cid.eql(&empty));
    try std.testing.expectError(error.InvalidFrame, ConnectionId.init("0123456789abcdefghijk"));
}
