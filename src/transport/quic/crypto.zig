const std = @import("std");
const types = @import("types.zig");

pub const Error = types.Error;

pub const CipherSuite = enum {
    aes_128_gcm_sha256,
    aes_256_gcm_sha384,
    chacha20_poly1305_sha256,
};

pub const InitialSecrets = struct {
    client: [32]u8,
    server: [32]u8,
};

pub const PacketKeys = struct {
    suite: CipherSuite,
    key: [32]u8,
    iv: [12]u8,
    hp: [32]u8,
    key_len: u8,
    iv_len: u8,
    hp_len: u8,
};

const Aes128 = std.crypto.core.aes.Aes128;
const Aes256 = std.crypto.core.aes.Aes256;
const Aes128Gcm = std.crypto.aead.aes_gcm.Aes128Gcm;
const Aes256Gcm = std.crypto.aead.aes_gcm.Aes256Gcm;
const ChaCha20Poly1305 = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
const ChaCha20IETF = std.crypto.stream.chacha.ChaCha20IETF;
const Ghash = std.crypto.onetimeauth.Ghash;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;
const HkdfSha384 = std.crypto.kdf.hkdf.Hkdf(std.crypto.auth.hmac.sha2.HmacSha384);

const initial_salt = [20]u8{
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
    0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
};

const retry_key = [16]u8{
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a,
    0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
};

const retry_nonce = [12]u8{
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
};

fn keyLen(suite: CipherSuite) u8 {
    return switch (suite) {
        .aes_128_gcm_sha256 => 16,
        .aes_256_gcm_sha384 => 32,
        .chacha20_poly1305_sha256 => 32,
    };
}

fn hpLen(suite: CipherSuite) u8 {
    return switch (suite) {
        .aes_128_gcm_sha256 => 16,
        .aes_256_gcm_sha384 => 32,
        .chacha20_poly1305_sha256 => 32,
    };
}

pub fn secretLen(suite: CipherSuite) u8 {
    return switch (suite) {
        .aes_128_gcm_sha256 => 32,
        .aes_256_gcm_sha384 => 48,
        .chacha20_poly1305_sha256 => 32,
    };
}

fn keysValid(keys: *const PacketKeys) bool {
    return keys.key_len == keyLen(keys.suite) and keys.iv_len == 12 and keys.hp_len == hpLen(keys.suite);
}

fn expandLabel(comptime Hkdf: type, secret: []const u8, label: []const u8, out: []u8) void {
    var prk: [Hkdf.prk_length]u8 = secret[0..Hkdf.prk_length].*;
    defer std.crypto.secureZero(u8, &prk);
    var info: [64]u8 = undefined;
    std.mem.writeInt(u16, info[0..2], @intCast(out.len), .big);
    info[2] = @intCast(6 + label.len);
    @memcpy(info[3..9], "tls13 ");
    @memcpy(info[9..][0..label.len], label);
    info[9 + label.len] = 0;
    Hkdf.expand(out, info[0 .. 10 + label.len], prk);
}

fn hkdfExpand(suite: CipherSuite, secret: []const u8, label: []const u8, out: []u8) void {
    switch (suite) {
        .aes_128_gcm_sha256, .chacha20_poly1305_sha256 => expandLabel(HkdfSha256, secret, label, out),
        .aes_256_gcm_sha384 => expandLabel(HkdfSha384, secret, label, out),
    }
}

pub fn deriveInitialSecrets(client_dcid: []const u8) types.Error!InitialSecrets {
    if (client_dcid.len > types.max_cid_len) return error.InvalidFrame;
    var initial_secret = HkdfSha256.extract(&initial_salt, client_dcid);
    defer std.crypto.secureZero(u8, &initial_secret);
    var out: InitialSecrets = undefined;
    expandLabel(HkdfSha256, &initial_secret, "client in", &out.client);
    expandLabel(HkdfSha256, &initial_secret, "server in", &out.server);
    return out;
}

pub fn derivePacketKeys(secret: []const u8, suite: CipherSuite) types.Error!PacketKeys {
    if (secret.len != secretLen(suite)) return error.InvalidFrame;
    var keys = PacketKeys{
        .suite = suite,
        .key = @splat(0),
        .iv = @splat(0),
        .hp = @splat(0),
        .key_len = keyLen(suite),
        .iv_len = 12,
        .hp_len = hpLen(suite),
    };
    hkdfExpand(suite, secret, "quic key", keys.key[0..keys.key_len]);
    hkdfExpand(suite, secret, "quic iv", keys.iv[0..keys.iv_len]);
    hkdfExpand(suite, secret, "quic hp", keys.hp[0..keys.hp_len]);
    return keys;
}

pub fn nextSecret(secret: []const u8, suite: CipherSuite) types.Error![48]u8 {
    if (secret.len != secretLen(suite)) return error.InvalidFrame;
    var out: [48]u8 = @splat(0);
    hkdfExpand(suite, secret, "quic ku", out[0..secretLen(suite)]);
    return out;
}

fn aesHeaderMask(comptime Aes: type, keys: *const PacketKeys, sample: *const [16]u8) [5]u8 {
    var key: [Aes.key_bits / 8]u8 = keys.hp[0 .. Aes.key_bits / 8].*;
    defer std.crypto.secureZero(u8, &key);
    const aes = Aes.initEnc(key);
    var block: [16]u8 = undefined;
    aes.encrypt(&block, sample);
    var mask: [5]u8 = undefined;
    @memcpy(&mask, block[0..5]);
    return mask;
}

pub fn headerProtectionMask(keys: *const PacketKeys, sample: *const [16]u8) types.Error![5]u8 {
    if (!keysValid(keys)) return error.InvalidFrame;
    const sample_bytes = sample.*;
    switch (keys.suite) {
        .aes_128_gcm_sha256 => return aesHeaderMask(Aes128, keys, sample),
        .aes_256_gcm_sha384 => return aesHeaderMask(Aes256, keys, sample),
        .chacha20_poly1305_sha256 => {
            var key: [32]u8 = keys.hp[0..32].*;
            defer std.crypto.secureZero(u8, &key);
            const counter = std.mem.readInt(u32, sample_bytes[0..4], .little);
            const nonce: [12]u8 = sample_bytes[4..16].*;
            var mask: [5]u8 = undefined;
            ChaCha20IETF.stream(&mask, counter, key, nonce);
            return mask;
        },
    }
}

fn packetNonce(keys: *const PacketKeys, packet_number: u64) [12]u8 {
    var nonce = keys.iv;
    var pn_bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &pn_bytes, packet_number, .big);
    for (nonce[4..], pn_bytes) |*byte, pn_byte| byte.* ^= pn_byte;
    return nonce;
}

fn encryptAead(comptime Aead: type, keys: *const PacketKeys, nonce: [12]u8, aad: []const u8, plaintext: []const u8, out: []u8) void {
    var key: [Aead.key_length]u8 = keys.key[0..Aead.key_length].*;
    defer std.crypto.secureZero(u8, &key);
    var tag: [Aead.tag_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &tag);
    Aead.encrypt(out[0..plaintext.len], &tag, plaintext, aad, nonce, key);
    @memcpy(out[plaintext.len..][0..Aead.tag_length], &tag);
}

fn decryptAead(comptime Aead: type, keys: *const PacketKeys, nonce: [12]u8, aad: []const u8, body: []const u8, tag: [Aead.tag_length]u8, out: []u8) bool {
    var key: [Aead.key_length]u8 = keys.key[0..Aead.key_length].*;
    defer std.crypto.secureZero(u8, &key);
    Aead.decrypt(out[0..body.len], body, tag, aad, nonce, key) catch return false;
    return true;
}

pub fn encryptPayload(keys: *const PacketKeys, packet_number: u64, aad: []const u8, plaintext: []const u8, out: []u8) types.Error!usize {
    if (!keysValid(keys)) return error.InvalidFrame;
    if (packet_number > types.max_varint) return error.InvalidFrame;
    if (plaintext.len > std.math.maxInt(u32) or aad.len > std.math.maxInt(u32)) return error.InvalidFrame;
    if (out.len < 16 or plaintext.len > out.len - 16) return error.Truncated;
    const nonce = packetNonce(keys, packet_number);
    switch (keys.suite) {
        .aes_128_gcm_sha256 => encryptAead(Aes128Gcm, keys, nonce, aad, plaintext, out),
        .aes_256_gcm_sha384 => encryptAead(Aes256Gcm, keys, nonce, aad, plaintext, out),
        .chacha20_poly1305_sha256 => encryptAead(ChaCha20Poly1305, keys, nonce, aad, plaintext, out),
    }
    return plaintext.len + 16;
}

pub fn decryptPayload(keys: *const PacketKeys, packet_number: u64, aad: []const u8, ciphertext: []const u8, out: []u8) types.Error!usize {
    if (!keysValid(keys)) return error.InvalidFrame;
    if (packet_number > types.max_varint) return error.InvalidFrame;
    if (ciphertext.len < 16) return error.Truncated;
    const body_len = ciphertext.len - 16;
    if (body_len > std.math.maxInt(u32) or aad.len > std.math.maxInt(u32)) return error.InvalidFrame;
    if (out.len < body_len) return error.Truncated;
    const nonce = packetNonce(keys, packet_number);
    var tag: [16]u8 = undefined;
    @memcpy(&tag, ciphertext[body_len..]);
    const ok = switch (keys.suite) {
        .aes_128_gcm_sha256 => decryptAead(Aes128Gcm, keys, nonce, aad, ciphertext[0..body_len], tag, out),
        .aes_256_gcm_sha384 => decryptAead(Aes256Gcm, keys, nonce, aad, ciphertext[0..body_len], tag, out),
        .chacha20_poly1305_sha256 => decryptAead(ChaCha20Poly1305, keys, nonce, aad, ciphertext[0..body_len], tag, out),
    };
    if (!ok) {
        std.crypto.secureZero(u8, out[0..body_len]);
        return error.InvalidFrame;
    }
    return body_len;
}

pub fn retryIntegrityTag(old_dcid: []const u8, retry_without_tag: []const u8) types.Error![16]u8 {
    if (old_dcid.len > types.max_cid_len) return error.InvalidFrame;
    if (retry_without_tag.len > std.math.maxInt(usize) - 1 - old_dcid.len) return error.InvalidFrame;
    const aad_len = 1 + old_dcid.len + retry_without_tag.len;
    if (aad_len > std.math.maxInt(u64) / 8) return error.InvalidFrame;
    const aes = Aes128.initEnc(retry_key);
    const zero_block: [16]u8 = @splat(0);
    var h: [16]u8 = undefined;
    aes.encrypt(&h, &zero_block);
    defer std.crypto.secureZero(u8, &h);
    var j0: [16]u8 = undefined;
    @memcpy(j0[0..12], &retry_nonce);
    std.mem.writeInt(u32, j0[12..16], 1, .big);
    var mask: [16]u8 = undefined;
    defer std.crypto.secureZero(u8, &mask);
    aes.encrypt(&mask, &j0);
    var mac = Ghash.init(&h);
    const len_byte = [1]u8{@intCast(old_dcid.len)};
    mac.update(&len_byte);
    mac.update(old_dcid);
    mac.update(retry_without_tag);
    mac.pad();
    var final_block: [16]u8 = @splat(0);
    std.mem.writeInt(u64, final_block[0..8], @as(u64, @intCast(aad_len)) * 8, .big);
    mac.update(&final_block);
    var tag: [16]u8 = undefined;
    mac.final(&tag);
    var i: usize = 0;
    while (i < 16) : (i += 1) tag[i] ^= mask[i];
    return tag;
}

fn hexNibble(c: u8) u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        else => unreachable,
    };
}

fn hex(comptime text: []const u8) [text.len / 2]u8 {
    var out: [text.len / 2]u8 = undefined;
    for (0..out.len) |i| {
        out[i] = (hexNibble(text[i * 2]) << 4) | hexNibble(text[i * 2 + 1]);
    }
    return out;
}

test "rfc 9001 a.1 initial secrets and keys" {
    const cid = hex("8394c8f03e515708");
    const secrets = try deriveInitialSecrets(&cid);
    try std.testing.expectEqualSlices(u8, &hex("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"), &secrets.client);
    try std.testing.expectEqualSlices(u8, &hex("3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b"), &secrets.server);

    const client_keys = try derivePacketKeys(&secrets.client, .aes_128_gcm_sha256);
    try std.testing.expectEqual(CipherSuite.aes_128_gcm_sha256, client_keys.suite);
    try std.testing.expectEqual(@as(u8, 16), client_keys.key_len);
    try std.testing.expectEqual(@as(u8, 12), client_keys.iv_len);
    try std.testing.expectEqual(@as(u8, 16), client_keys.hp_len);
    try std.testing.expectEqualSlices(u8, &hex("1f369613dd76d5467730efcbe3b1a22d"), client_keys.key[0..16]);
    try std.testing.expectEqualSlices(u8, &hex("fa044b2f42a3fd3b46fb255c"), &client_keys.iv);
    try std.testing.expectEqualSlices(u8, &hex("9f50449e04a0e810283a1e9933adedd2"), client_keys.hp[0..16]);

    const server_keys = try derivePacketKeys(&secrets.server, .aes_128_gcm_sha256);
    try std.testing.expectEqualSlices(u8, &hex("cf3a5331653c364c88f0f379b6067e37"), server_keys.key[0..16]);
    try std.testing.expectEqualSlices(u8, &hex("0ac1493ca1905853b0bba03e"), &server_keys.iv);
    try std.testing.expectEqualSlices(u8, &hex("c206b8d9b9f0f37644430b490eeaa314"), server_keys.hp[0..16]);

    const too_long: [types.max_cid_len + 1]u8 = @splat(0);
    try std.testing.expectError(error.InvalidFrame, deriveInitialSecrets(&too_long));
}

test "rfc 9001 a.2 client initial packet protection" {
    const secrets = try deriveInitialSecrets(&hex("8394c8f03e515708"));
    const keys = try derivePacketKeys(&secrets.client, .aes_128_gcm_sha256);
    const a2_crypto = hex("060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e86804fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578616d706c652e636f6dff01000100000a00080006001d0017001800100007000504616c706e000500050100000000003300260024001d00209370b2c9caa47fbabaf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b0003020304000d0010000e0403050306030203080408050806002d00020101001c00024001003900320408ffffffffffffffff05048000ffff07048000ffff0801100104800075300901100f088394c8f03e51570806048000ffff");
    try std.testing.expectEqual(@as(usize, 245), a2_crypto.len);
    var plaintext: [1162]u8 = @splat(0);
    @memcpy(plaintext[0..a2_crypto.len], &a2_crypto);
    const header = hex("c300000001088394c8f03e5157080000449e00000002");
    var out: [1162 + 16]u8 = undefined;
    const written = try encryptPayload(&keys, 2, &header, &plaintext, &out);
    try std.testing.expectEqual(@as(usize, 1178), written);
    try std.testing.expectEqualSlices(u8, &hex("d1b1c98dd7689fb8ec11d242b123dc9b"), out[0..16]);
    try std.testing.expectEqualSlices(u8, &hex("e221af44860018ab0856972e194cd934"), out[1162..1178]);

    const sample: [16]u8 = out[0..16].*;
    const mask = try headerProtectionMask(&keys, &sample);
    try std.testing.expectEqualSlices(u8, &hex("437b9aec36"), &mask);
    var protected_header = header;
    protected_header[0] ^= mask[0] & 0x0f;
    for (protected_header[18..22], mask[1..5]) |*b, m| b.* ^= m;
    try std.testing.expectEqualSlices(u8, &hex("c000000001088394c8f03e5157080000449e7b9aec34"), &protected_header);
}

test "rfc 9001 a.3 server initial packet protection" {
    const secrets = try deriveInitialSecrets(&hex("8394c8f03e515708"));
    const keys = try derivePacketKeys(&secrets.server, .aes_128_gcm_sha256);
    const packet = hex("cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc42158407dd074ee");
    const header = hex("c1000000010008f067a5502a4262b50040750001");
    const sample: [16]u8 = packet[22..38].*;
    const mask = try headerProtectionMask(&keys, &sample);
    try std.testing.expectEqualSlices(u8, &hex("2ec0d8356a"), &mask);
    var protected_header = header;
    protected_header[0] ^= mask[0] & 0x0f;
    for (protected_header[18..20], mask[1..3]) |*b, m| b.* ^= m;
    try std.testing.expectEqualSlices(u8, packet[0..20], &protected_header);

    var plaintext: [99]u8 = undefined;
    const dec_len = try decryptPayload(&keys, 1, &header, packet[20..], &plaintext);
    try std.testing.expectEqual(@as(usize, 99), dec_len);
    try std.testing.expectEqualSlices(u8, &hex("02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf73988cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c940d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00020304"), &plaintext);
    var encrypted: [99 + 16]u8 = undefined;
    const enc_len = try encryptPayload(&keys, 1, &header, &plaintext, &encrypted);
    try std.testing.expectEqual(@as(usize, 115), enc_len);
    try std.testing.expectEqualSlices(u8, packet[20..], &encrypted);
}

test "rfc 9001 a.4 retry integrity tag" {
    const packet = hex("ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba");
    const odcid = hex("8394c8f03e515708");
    const tag = try retryIntegrityTag(&odcid, packet[0..20]);
    try std.testing.expectEqualSlices(u8, packet[20..36], &tag);
    const too_long: [types.max_cid_len + 1]u8 = @splat(0);
    try std.testing.expectError(error.InvalidFrame, retryIntegrityTag(&too_long, packet[0..20]));
}

test "rfc 9001 a.5 chacha20 short header packet protection" {
    const secret = hex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b");
    const keys = try derivePacketKeys(&secret, .chacha20_poly1305_sha256);
    try std.testing.expectEqual(@as(u8, 32), keys.key_len);
    try std.testing.expectEqual(@as(u8, 12), keys.iv_len);
    try std.testing.expectEqual(@as(u8, 32), keys.hp_len);
    try std.testing.expectEqualSlices(u8, &hex("c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8"), &keys.key);
    try std.testing.expectEqualSlices(u8, &hex("e0459b3474bdd0e44a41c144"), &keys.iv);
    try std.testing.expectEqualSlices(u8, &hex("25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4"), &keys.hp);
    const ku = try nextSecret(&secret, .chacha20_poly1305_sha256);
    try std.testing.expectEqualSlices(u8, &hex("1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9"), ku[0..32]);
    const zero16: [16]u8 = @splat(0);
    try std.testing.expectEqualSlices(u8, &zero16, ku[32..48]);

    const packet = hex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb");
    const header = hex("4200bff4");
    const plaintext = hex("01");
    const pn: u64 = 654360564;
    const sample: [16]u8 = packet[5..21].*;
    const mask = try headerProtectionMask(&keys, &sample);
    try std.testing.expectEqualSlices(u8, &hex("aefefe7d03"), &mask);
    var protected_header = header;
    protected_header[0] ^= mask[0] & 0x0f;
    for (protected_header[1..4], mask[1..4]) |*b, m| b.* ^= m;
    try std.testing.expectEqualSlices(u8, packet[0..4], &protected_header);

    var decrypted: [1]u8 = undefined;
    const dec_len = try decryptPayload(&keys, pn, &header, packet[4..], &decrypted);
    try std.testing.expectEqual(@as(usize, 1), dec_len);
    try std.testing.expectEqualSlices(u8, &plaintext, &decrypted);
    var encrypted: [17]u8 = undefined;
    const enc_len = try encryptPayload(&keys, pn, &header, &plaintext, &encrypted);
    try std.testing.expectEqual(@as(usize, 17), enc_len);
    try std.testing.expectEqualSlices(u8, packet[4..], &encrypted);

    var manual_cipher: [1]u8 = undefined;
    var manual_tag: [16]u8 = undefined;
    ChaCha20Poly1305.encrypt(&manual_cipher, &manual_tag, &plaintext, &header, hex("e0459b3474bdd0e46d417eb0"), keys.key);
    var expected: [17]u8 = undefined;
    @memcpy(expected[0..1], &manual_cipher);
    @memcpy(expected[1..17], &manual_tag);
    try std.testing.expectEqualSlices(u8, &expected, &encrypted);
}

fn checkSuiteRoundTrip(suite: CipherSuite, secret: []const u8) !void {
    const keys = try derivePacketKeys(secret, suite);
    const aad = "header bytes";
    var plaintext: [257]u8 = undefined;
    for (&plaintext, 0..) |*b, i| b.* = @intCast((i * 7) & 0xff);
    var encrypted: [257 + 16]u8 = undefined;
    const enc_len = try encryptPayload(&keys, 0x12345, aad, &plaintext, &encrypted);
    try std.testing.expectEqual(plaintext.len + 16, enc_len);
    var decrypted: [257]u8 = undefined;
    const dec_len = try decryptPayload(&keys, 0x12345, aad, &encrypted, &decrypted);
    try std.testing.expectEqual(plaintext.len, dec_len);
    try std.testing.expectEqualSlices(u8, &plaintext, &decrypted);

    var empty_plain: [0]u8 = .{};
    var empty_enc: [16]u8 = undefined;
    const empty_enc_len = try encryptPayload(&keys, 1, &.{}, &empty_plain, &empty_enc);
    try std.testing.expectEqual(@as(usize, 16), empty_enc_len);
    var empty_out: [0]u8 = .{};
    const empty_dec_len = try decryptPayload(&keys, 1, &.{}, &empty_enc, &empty_out);
    try std.testing.expectEqual(@as(usize, 0), empty_dec_len);

    encrypted[plaintext.len] ^= 0x01;
    @memset(decrypted[0..], 0xaa);
    try std.testing.expectError(error.InvalidFrame, decryptPayload(&keys, 0x12345, aad, &encrypted, &decrypted));
    for (decrypted[0..]) |b| try std.testing.expectEqual(@as(u8, 0), b);
}

test "round trips and wrong tag rejection for all suites" {
    var secret32: [32]u8 = undefined;
    for (&secret32, 0..) |*b, i| b.* = @intCast(i);
    var secret48: [48]u8 = undefined;
    for (&secret48, 0..) |*b, i| b.* = @intCast(i);
    try checkSuiteRoundTrip(.aes_128_gcm_sha256, &secret32);
    try checkSuiteRoundTrip(.aes_256_gcm_sha384, &secret48);
    try checkSuiteRoundTrip(.chacha20_poly1305_sha256, &secret32);
    const keys256 = try derivePacketKeys(&secret48, .aes_256_gcm_sha384);
    try std.testing.expectEqual(@as(u8, 32), keys256.key_len);
    try std.testing.expectEqual(@as(u8, 32), keys256.hp_len);
    const next48 = try nextSecret(&secret48, .aes_256_gcm_sha384);
    try std.testing.expect(!std.mem.eql(u8, &secret48, &next48));
}

test "nonce derivation and boundary packet numbers" {
    const secrets = try deriveInitialSecrets(&hex("8394c8f03e515708"));
    const keys = try derivePacketKeys(&secrets.server, .aes_128_gcm_sha256);
    const aad = [_]u8{ 1, 2, 3 };
    const plaintext = [_]u8{ 4, 5, 6, 7 };
    const packet_numbers = [_]u64{ 0, 1, 2, (@as(u64, 1) << 62) - 1 };
    for (packet_numbers) |pn| {
        var expected_nonce = keys.iv;
        var pn_bytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &pn_bytes, pn, .big);
        for (expected_nonce[4..], pn_bytes) |*b, p| b.* ^= p;
        var expected_ct: [4]u8 = undefined;
        var expected_tag: [16]u8 = undefined;
        Aes128Gcm.encrypt(&expected_ct, &expected_tag, &plaintext, &aad, expected_nonce, keys.key[0..16].*);
        var actual: [plaintext.len + 16]u8 = undefined;
        const written = try encryptPayload(&keys, pn, &aad, &plaintext, &actual);
        try std.testing.expectEqual(@as(usize, plaintext.len + 16), written);
        try std.testing.expectEqualSlices(u8, &expected_ct, actual[0..plaintext.len]);
        try std.testing.expectEqualSlices(u8, &expected_tag, actual[plaintext.len..][0..16]);
    }
    var out: [plaintext.len + 16]u8 = undefined;
    try std.testing.expectError(error.InvalidFrame, encryptPayload(&keys, (@as(u64, 1) << 62), &aad, &plaintext, &out));
}

test "validation rejects malformed keys buffers and secrets" {
    const secret32: [32]u8 = @splat(0x11);
    const secret48: [48]u8 = @splat(0x22);
    try std.testing.expectError(error.InvalidFrame, derivePacketKeys(secret32[0..31], .aes_128_gcm_sha256));
    try std.testing.expectError(error.InvalidFrame, derivePacketKeys(&secret32, .aes_256_gcm_sha384));
    try std.testing.expectError(error.InvalidFrame, derivePacketKeys(secret48[0..47], .aes_256_gcm_sha384));
    try std.testing.expectError(error.InvalidFrame, nextSecret(secret32[0..31], .chacha20_poly1305_sha256));

    const keys = try derivePacketKeys(&secret32, .aes_128_gcm_sha256);
    const aad = "aad";
    const plaintext = "plaintext";
    var too_small_out: [plaintext.len + 15]u8 = undefined;
    try std.testing.expectError(error.Truncated, encryptPayload(&keys, 0, aad, plaintext, &too_small_out));
    var encrypted: [plaintext.len + 16]u8 = undefined;
    _ = try encryptPayload(&keys, 0, aad, plaintext, &encrypted);
    var too_small_decrypt: [plaintext.len - 1]u8 = undefined;
    try std.testing.expectError(error.Truncated, decryptPayload(&keys, 0, aad, &encrypted, &too_small_decrypt));
    try std.testing.expectError(error.Truncated, decryptPayload(&keys, 0, aad, encrypted[0..15], &too_small_decrypt));
    var decrypted: [plaintext.len]u8 = undefined;
    try std.testing.expectError(error.InvalidFrame, decryptPayload(&keys, 1, aad, &encrypted, &decrypted));

    var bad_keys = keys;
    bad_keys.key_len = 0;
    try std.testing.expectError(error.InvalidFrame, encryptPayload(&bad_keys, 0, aad, plaintext, &encrypted));
    const sample: [16]u8 = @splat(0);
    try std.testing.expectError(error.InvalidFrame, headerProtectionMask(&bad_keys, &sample));
    bad_keys = keys;
    bad_keys.iv_len = 11;
    try std.testing.expectError(error.InvalidFrame, encryptPayload(&bad_keys, 0, aad, plaintext, &encrypted));
    bad_keys = keys;
    bad_keys.hp_len = 0;
    try std.testing.expectError(error.InvalidFrame, headerProtectionMask(&bad_keys, &sample));
}

test "secret length by suite" {
    try std.testing.expectEqual(@as(u8, 32), secretLen(.aes_128_gcm_sha256));
    try std.testing.expectEqual(@as(u8, 48), secretLen(.aes_256_gcm_sha384));
    try std.testing.expectEqual(@as(u8, 32), secretLen(.chacha20_poly1305_sha256));
}
