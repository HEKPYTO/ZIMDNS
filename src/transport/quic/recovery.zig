const std = @import("std");
const types = @import("types.zig");
const frame = @import("frame.zig");
const varint = @import("varint.zig");

pub const max_ack_ranges: usize = 64;
pub const max_tracked_packets: usize = 128;
pub const max_datagram_size: usize = 1200;
pub const initial_cwnd: usize = 10 * max_datagram_size;
pub const min_cwnd: usize = 2 * max_datagram_size;
pub const max_ack_delay_ns: u64 = 25_000_000;
pub const timer_granularity_ns: u64 = 1_000_000;
pub const initial_rtt_ns: u64 = 333_000_000;
pub const packet_threshold: u64 = 3;
const space_count = @typeInfo(types.PacketNumberSpace).@"enum".field_names.len;
pub const max_loss_entries: usize = max_tracked_packets * space_count;

pub const Error = types.Error || error{ TooManyInFlight, TooManyAckRanges };

pub const TimeoutKind = enum {
    loss_time,
    pto,
};

pub const Timeout = struct {
    space: types.PacketNumberSpace,
    kind: TimeoutKind,
    deadline_ns: u64,
};

fn writeVarint(out: []u8, pos: *usize, value: u64) types.Error!void {
    const written = try varint.encode(out[pos.*..], value);
    pos.* += written;
}

pub const AckRangeSet = struct {
    ranges: [max_ack_ranges]frame.AckRange = undefined,
    len: usize = 0,

    pub fn insert(self: *AckRangeSet, pn: u64) Error!void {
        if (self.len == 0) {
            self.ranges[0] = .{ .smallest = pn, .largest = pn };
            self.len = 1;
            return;
        }
        var i: usize = 0;
        while (i < self.len) : (i += 1) {
            const r = &self.ranges[i];
            if (pn > r.largest) {
                if (pn - r.largest == 1) {
                    r.largest = pn;
                    return;
                }
                return self.insertAt(i, .{ .smallest = pn, .largest = pn });
            }
            if (pn >= r.smallest) return;
            if (r.smallest - pn == 1) {
                r.smallest = pn;
                if (i + 1 < self.len) {
                    const next = &self.ranges[i + 1];
                    if (r.smallest > next.largest and r.smallest - next.largest == 1) {
                        r.smallest = next.smallest;
                        self.removeAt(i + 1);
                    }
                }
                return;
            }
        }
        try self.insertAt(self.len, .{ .smallest = pn, .largest = pn });
    }

    pub fn serialize(self: *const AckRangeSet, out: []u8) types.Error!usize {
        if (self.len == 0) return error.InvalidFrame;
        var pos: usize = 0;
        const first = self.ranges[0];
        try writeVarint(out, &pos, first.largest);
        try writeVarint(out, &pos, 0);
        try writeVarint(out, &pos, @intCast(self.len - 1));
        try writeVarint(out, &pos, first.largest - first.smallest);
        var i: usize = 1;
        while (i < self.len) : (i += 1) {
            const prev = self.ranges[i - 1];
            const r = self.ranges[i];
            try writeVarint(out, &pos, prev.smallest - r.largest - 2);
            try writeVarint(out, &pos, r.largest - r.smallest);
        }
        return pos;
    }

    pub fn largest(self: *const AckRangeSet) ?u64 {
        if (self.len == 0) return null;
        return self.ranges[0].largest;
    }

    pub fn count(self: *const AckRangeSet) usize {
        return self.len;
    }

    fn insertAt(self: *AckRangeSet, index: usize, value: frame.AckRange) Error!void {
        if (self.len >= max_ack_ranges) return error.TooManyAckRanges;
        var j = self.len;
        while (j > index) : (j -= 1) {
            self.ranges[j] = self.ranges[j - 1];
        }
        self.ranges[index] = value;
        self.len += 1;
    }

    fn removeAt(self: *AckRangeSet, index: usize) void {
        var j = index;
        while (j + 1 < self.len) : (j += 1) {
            self.ranges[j] = self.ranges[j + 1];
        }
        self.len -= 1;
    }
};

pub fn encodePacketNumber(full_pn: u64, largest_acked: ?u64) struct { bytes: [4]u8, len: u3 } {
    const num_unacked: u64 = if (largest_acked) |la|
        (if (full_pn > la) full_pn - la else 1)
    else
        full_pn +| 1;
    const len: usize = if (num_unacked <= (@as(u64, 1) << 7))
        1
    else if (num_unacked <= (@as(u64, 1) << 15))
        2
    else if (num_unacked <= (@as(u64, 1) << 23))
        3
    else
        4;
    var bytes = [4]u8{ 0, 0, 0, 0 };
    var i: usize = 0;
    while (i < len) : (i += 1) {
        const shift: u6 = @intCast((len - 1 - i) * 8);
        bytes[i] = @truncate(full_pn >> shift);
    }
    return .{ .bytes = bytes, .len = @intCast(len) };
}

pub fn decodePacketNumber(largest_pn: ?u64, truncated: u64, pn_len: u3) types.Error!u64 {
    if (pn_len == 0 or pn_len > 4) return error.InvalidFrame;
    const len: usize = @intCast(pn_len);
    const nbits: u6 = @intCast(len * 8);
    const pn_win: u64 = @as(u64, 1) << nbits;
    const pn_hwin = pn_win >> 1;
    const pn_mask = pn_win - 1;
    const expected: u64 = if (largest_pn) |lp| blk: {
        if (lp > types.max_varint) return error.InvalidFrame;
        break :blk lp + 1;
    } else 0;
    const candidate = (expected & ~pn_mask) | (truncated & pn_mask);
    if (candidate + pn_hwin <= expected and candidate < (@as(u64, 1) << 62) - pn_win) {
        return candidate + pn_win;
    }
    if (candidate > expected + pn_hwin and candidate >= pn_win) {
        return candidate - pn_win;
    }
    return candidate;
}

pub const SentPacket = struct {
    pn: u64,
    sent_at_ns: u64,
    size: u16,
    ack_eliciting: bool,
    in_flight: bool,
};

pub const LossResult = struct {
    lost_count: usize = 0,
    lost_pns: [max_loss_entries]u64 = @splat(0),
    acked_count: usize = 0,
    acked_pns: [max_loss_entries]u64 = @splat(0),
};

const SpaceState = struct {
    packets: [max_tracked_packets]SentPacket = undefined,
    count: usize = 0,
    largest_sent_pn: ?u64 = null,
    largest_acked: ?u64 = null,
    loss_time_ns: ?u64 = null,
    pto_count: u8 = 0,
};

pub const Recovery = struct {
    spaces: [space_count]SpaceState = @splat(.{}),
    bytes_in_flight: usize = 0,
    congestion_window: usize = initial_cwnd,
    ssthresh: usize = std.math.maxInt(usize),
    recovery_start_time_ns: ?u64 = null,
    handshake_confirmed: bool = false,
    smoothed_rtt_ns: u64 = initial_rtt_ns,
    rttvar_ns: u64 = initial_rtt_ns / 2,
    min_rtt_ns: ?u64 = null,
    latest_rtt_ns: u64 = 0,

    fn spacePtr(self: *Recovery, space: types.PacketNumberSpace) *SpaceState {
        const index: usize = @backingInt(space);
        std.debug.assert(index < space_count);
        return &self.spaces[index];
    }

    fn spacePtrConst(self: *const Recovery, space: types.PacketNumberSpace) *const SpaceState {
        const index: usize = @backingInt(space);
        std.debug.assert(index < space_count);
        return &self.spaces[index];
    }

    pub fn onPacketSent(self: *Recovery, space: types.PacketNumberSpace, pkt: SentPacket) Error!void {
        const space_state = self.spacePtr(space);
        if (!pkt.ack_eliciting and !pkt.in_flight) {
            if (space_state.largest_sent_pn == null or pkt.pn > space_state.largest_sent_pn.?) {
                space_state.largest_sent_pn = pkt.pn;
            }
            return;
        }
        if (space_state.count >= max_tracked_packets) return error.TooManyInFlight;
        var i: usize = 0;
        while (i < space_state.count) : (i += 1) {
            if (space_state.packets[i].pn == pkt.pn) return error.InvalidFrame;
        }
        space_state.packets[space_state.count] = pkt;
        space_state.count += 1;
        if (space_state.largest_sent_pn == null or pkt.pn > space_state.largest_sent_pn.?) {
            space_state.largest_sent_pn = pkt.pn;
        }
        self.onPacketSentCongestion(pkt);
    }

    pub fn onAckFrame(self: *Recovery, space: types.PacketNumberSpace, ack: frame.AckFrame, now_ns: u64) types.Error!LossResult {
        var result = LossResult{};
        if (ack.largest_ack > types.max_varint) return error.InvalidFrame;
        const space_state = self.spacePtr(space);
        const largest_sent = space_state.largest_sent_pn orelse return error.InvalidFrame;
        if (ack.largest_ack > largest_sent) return error.InvalidFrame;

        var acked_mask: u128 = 0;
        const first_range = try ack.firstRange();
        markAckedRange(space_state, first_range, &acked_mask);
        var ranges = try ack.iterator();
        while (try ranges.next()) |range| {
            markAckedRange(space_state, range, &acked_mask);
        }

        if (space_state.largest_acked == null or ack.largest_ack > space_state.largest_acked.?) {
            space_state.largest_acked = ack.largest_ack;
        }

        var acked_in_flight: [max_tracked_packets]SentPacket = undefined;
        var acked_in_flight_count: usize = 0;
        if (acked_mask != 0) {
            var largest_newly_acked_pn: ?u64 = null;
            var largest_newly_acked: ?SentPacket = null;
            var write: usize = 0;
            var idx: usize = 0;
            while (idx < space_state.count) : (idx += 1) {
                const pkt = space_state.packets[idx];
                const was_acked = (acked_mask & (@as(u128, 1) << @intCast(idx))) != 0;
                if (was_acked) {
                    result.acked_pns[result.acked_count] = pkt.pn;
                    result.acked_count += 1;
                    if (largest_newly_acked_pn == null or pkt.pn > largest_newly_acked_pn.?) {
                        largest_newly_acked_pn = pkt.pn;
                        largest_newly_acked = pkt;
                    }
                    if (pkt.in_flight) {
                        self.bytes_in_flight -|= pkt.size;
                        acked_in_flight[acked_in_flight_count] = pkt;
                        acked_in_flight_count += 1;
                    }
                } else {
                    space_state.packets[write] = pkt;
                    write += 1;
                }
            }
            space_state.count = write;

            if (largest_newly_acked) |pkt| {
                if (pkt.pn == ack.largest_ack and pkt.ack_eliciting) {
                    self.updateRtt(now_ns, pkt.sent_at_ns, ack.ack_delay);
                }
            }
        }

        self.detectLost(space_state, now_ns, &result);
        self.onPacketsAckedCongestion(acked_in_flight[0..acked_in_flight_count]);
        space_state.pto_count = 0;
        return result;
    }

    pub fn pollDeadline(self: *const Recovery, now_ns: u64) ?u64 {
        const timeout = self.nextOutstandingTimeout() orelse return null;
        return @max(timeout.deadline_ns, now_ns);
    }

    pub fn nextTimeout(self: *const Recovery, now_ns: u64) ?Timeout {
        const timeout = self.nextOutstandingTimeout() orelse return null;
        if (timeout.deadline_ns <= now_ns) return timeout;
        return null;
    }

    pub fn onAckTimeout(self: *Recovery, now_ns: u64) LossResult {
        var result = LossResult{};
        var i: usize = 0;
        while (i < self.spaces.len) : (i += 1) {
            const space_state = &self.spaces[i];
            if (space_state.loss_time_ns) |loss_time| {
                if (now_ns >= loss_time) self.detectLost(space_state, now_ns, &result);
            }
        }
        return result;
    }

    pub fn markProbe(self: *Recovery, space: types.PacketNumberSpace) void {
        const space_state = self.spacePtr(space);
        if (space_state.pto_count < 63) space_state.pto_count += 1;
    }

    pub fn canSend(self: *const Recovery, bytes: usize) bool {
        const remaining = self.congestion_window -| self.bytes_in_flight;
        return bytes <= remaining;
    }

    pub fn discardSpace(self: *Recovery, space: types.PacketNumberSpace) void {
        const space_state = self.spacePtr(space);
        var i: usize = 0;
        while (i < space_state.count) : (i += 1) {
            if (space_state.packets[i].in_flight) self.bytes_in_flight -|= space_state.packets[i].size;
        }
        space_state.count = 0;
        space_state.largest_acked = null;
        space_state.loss_time_ns = null;
        space_state.pto_count = 0;
    }

    pub fn largestAcked(self: *const Recovery, space: types.PacketNumberSpace) ?u64 {
        return self.spacePtrConst(space).largest_acked;
    }

    pub fn bytesInFlight(self: *const Recovery) usize {
        return self.bytes_in_flight;
    }

    pub fn cwnd(self: *const Recovery) usize {
        return self.congestion_window;
    }

    fn onPacketSentCongestion(self: *Recovery, pkt: SentPacket) void {
        if (pkt.in_flight) self.bytes_in_flight +|= pkt.size;
    }

    pub fn onHandshakeConfirmed(self: *Recovery) void {
        self.handshake_confirmed = true;
    }

    fn inCongestionRecovery(self: *const Recovery, sent_at_ns: u64) bool {
        const start = self.recovery_start_time_ns orelse return false;
        return sent_at_ns <= start;
    }

    fn onPacketsLost(self: *Recovery, now_ns: u64, sent_at_ns: u64) void {
        if (self.inCongestionRecovery(sent_at_ns)) return;
        self.recovery_start_time_ns = now_ns;
        const halved = self.congestion_window / 2;
        self.ssthresh = @max(halved, min_cwnd);
        self.congestion_window = self.ssthresh;
    }

    fn onPacketsAckedCongestion(self: *Recovery, packets: []const SentPacket) void {
        var i: usize = 0;
        while (i < packets.len) : (i += 1) {
            const pkt = packets[i];
            if (!pkt.in_flight or self.inCongestionRecovery(pkt.sent_at_ns)) continue;
            if (self.congestion_window < self.ssthresh) {
                self.congestion_window +|= pkt.size;
            } else {
                const increment: u128 = (@as(u128, max_datagram_size) * pkt.size) / self.congestion_window;
                const capped: u128 = @min(increment, @as(u128, std.math.maxInt(usize)));
                self.congestion_window +|= @intCast(capped);
            }
        }
    }

    fn updateRtt(self: *Recovery, now_ns: u64, sent_at_ns: u64, ack_delay_us: u64) void {
        const latest = now_ns -| sent_at_ns;
        self.latest_rtt_ns = latest;
        if (self.min_rtt_ns == null) {
            self.min_rtt_ns = latest;
            self.smoothed_rtt_ns = latest;
            self.rttvar_ns = latest / 2;
            return;
        }
        const min_rtt = @min(self.min_rtt_ns.?, latest);
        self.min_rtt_ns = min_rtt;
        const max_delay_us: u64 = max_ack_delay_ns / 1000;
        const effective_delay_us: u64 = if (self.handshake_confirmed) @min(ack_delay_us, max_delay_us) else ack_delay_us;
        const delay_ns: u64 = effective_delay_us *| 1000;
        var adjusted = latest;
        if (latest >= min_rtt) {
            const diff = latest - min_rtt;
            if (diff >= delay_ns) adjusted = latest - delay_ns;
        }
        const abs_diff = if (self.smoothed_rtt_ns > adjusted) self.smoothed_rtt_ns - adjusted else adjusted - self.smoothed_rtt_ns;
        const new_rttvar = (@as(u128, self.rttvar_ns) * 3 + abs_diff) / 4;
        const new_smoothed = (@as(u128, self.smoothed_rtt_ns) * 7 + adjusted) / 8;
        self.rttvar_ns = @intCast(@min(new_rttvar, std.math.maxInt(u64)));
        self.smoothed_rtt_ns = @intCast(@min(new_smoothed, std.math.maxInt(u64)));
    }

    fn lossDelayNs(self: *const Recovery) u64 {
        const rtt = @max(self.latest_rtt_ns, self.smoothed_rtt_ns);
        const scaled = (@as(u128, rtt) * 9) / 8;
        const as_u64: u64 = @intCast(@min(scaled, std.math.maxInt(u64)));
        return @max(as_u64, timer_granularity_ns);
    }

    fn ptoDurationNs(self: *const Recovery, space: types.PacketNumberSpace, probe_count: u8) u64 {
        const var_term = @max(self.rttvar_ns *| 4, timer_granularity_ns);
        const ack_delay: u64 = if (space == .application) max_ack_delay_ns else 0;
        const base = self.smoothed_rtt_ns +| var_term +| ack_delay;
        const shift: u7 = @intCast(@min(probe_count, 63));
        const factor: u128 = @as(u128, 1) << shift;
        const scaled: u128 = @as(u128, base) * factor;
        return @intCast(@min(scaled, std.math.maxInt(u64)));
    }

    fn ptoDeadline(self: *const Recovery, space_state: *const SpaceState, space: types.PacketNumberSpace) ?u64 {
        var last_ack_eliciting: ?u64 = null;
        var i: usize = 0;
        while (i < space_state.count) : (i += 1) {
            const pkt = space_state.packets[i];
            if (pkt.ack_eliciting and pkt.in_flight) {
                if (last_ack_eliciting == null or pkt.sent_at_ns > last_ack_eliciting.?) {
                    last_ack_eliciting = pkt.sent_at_ns;
                }
            }
        }
        if (last_ack_eliciting) |last| {
            return last +| self.ptoDurationNs(space, space_state.pto_count);
        }
        return null;
    }

    fn nextOutstandingTimeout(self: *const Recovery) ?Timeout {
        var best: ?Timeout = null;
        var i: usize = 0;
        while (i < self.spaces.len) : (i += 1) {
            const loss_time = self.spaces[i].loss_time_ns orelse continue;
            if (best == null or loss_time < best.?.deadline_ns) {
                best = .{
                    .space = @fromBackingInt(@as(u2, @intCast(i))),
                    .kind = .loss_time,
                    .deadline_ns = loss_time,
                };
            }
        }
        i = 0;
        while (i < self.spaces.len) : (i += 1) {
            const space: types.PacketNumberSpace = @fromBackingInt(@as(u2, @intCast(i)));
            const deadline = self.ptoDeadline(&self.spaces[i], space) orelse continue;
            if (best == null or deadline < best.?.deadline_ns) {
                best = .{ .space = space, .kind = .pto, .deadline_ns = deadline };
            }
        }
        return best;
    }

    fn detectLost(self: *Recovery, space_state: *SpaceState, now_ns: u64, result: *LossResult) void {
        const largest_acked = space_state.largest_acked orelse {
            space_state.loss_time_ns = null;
            return;
        };
        const loss_delay = self.lossDelayNs();
        var loss_time: ?u64 = null;
        var last_lost_sent_at: ?u64 = null;
        var write: usize = 0;
        var i: usize = 0;
        while (i < space_state.count) : (i += 1) {
            const pkt = space_state.packets[i];
            if (pkt.pn <= largest_acked) {
                const packet_lost = largest_acked - pkt.pn >= packet_threshold;
                const time_lost = now_ns >= pkt.sent_at_ns and now_ns - pkt.sent_at_ns >= loss_delay;
                if (packet_lost or time_lost) {
                    result.lost_pns[result.lost_count] = pkt.pn;
                    result.lost_count += 1;
                    if (pkt.in_flight) {
                        self.bytes_in_flight -|= pkt.size;
                        if (last_lost_sent_at == null or pkt.sent_at_ns > last_lost_sent_at.?) {
                            last_lost_sent_at = pkt.sent_at_ns;
                        }
                    }
                    continue;
                }
                const deadline = pkt.sent_at_ns +| loss_delay;
                if (loss_time == null or deadline < loss_time.?) loss_time = deadline;
            }
            space_state.packets[write] = pkt;
            write += 1;
        }
        space_state.count = write;
        space_state.loss_time_ns = loss_time;
        if (last_lost_sent_at) |sent_at_ns| self.onPacketsLost(now_ns, sent_at_ns);
    }
};

fn markAckedRange(space_state: *const SpaceState, range: frame.AckRange, acked_mask: *u128) void {
    var i: usize = 0;
    while (i < space_state.count) : (i += 1) {
        const pn = space_state.packets[i].pn;
        if (pn >= range.smallest and pn <= range.largest) {
            acked_mask.* |= (@as(u128, 1) << @intCast(i));
        }
    }
}

fn makeAck(largest: u64, first: u64, range_count: u64, remaining: []const u8) frame.AckFrame {
    return .{
        .largest_ack = largest,
        .ack_delay = 0,
        .first_ack_range = first,
        .range_count = range_count,
        .remaining = remaining,
    };
}

fn encodedValue(enc: anytype) u64 {
    var value: u64 = 0;
    var i: usize = 0;
    while (i < enc.len) : (i += 1) {
        value = (value << 8) | enc.bytes[i];
    }
    return value;
}

fn expectTimeout(actual: ?Timeout, space: types.PacketNumberSpace, kind: TimeoutKind, deadline_ns: u64) !void {
    const timeout = actual orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(space, timeout.space);
    try std.testing.expectEqual(kind, timeout.kind);
    try std.testing.expectEqual(deadline_ns, timeout.deadline_ns);
}

test "packet number encode decode boundaries and wrap" {
    try std.testing.expectEqual(@as(u3, 1), encodePacketNumber(0, null).len);
    try std.testing.expectEqual(@as(u3, 1), encodePacketNumber(127, null).len);
    try std.testing.expectEqual(@as(u3, 2), encodePacketNumber(128, null).len);
    try std.testing.expectEqual(@as(u3, 2), encodePacketNumber(32767, null).len);
    try std.testing.expectEqual(@as(u3, 3), encodePacketNumber(32768, null).len);
    try std.testing.expectEqual(@as(u3, 3), encodePacketNumber(8_388_607, null).len);
    try std.testing.expectEqual(@as(u3, 4), encodePacketNumber(8_388_608, null).len);

    try std.testing.expectEqual(@as(u3, 1), encodePacketNumber(1128, 1000).len);
    try std.testing.expectEqual(@as(u3, 2), encodePacketNumber(1129, 1000).len);
    try std.testing.expectEqual(@as(u3, 2), encodePacketNumber(33_768, 1000).len);
    try std.testing.expectEqual(@as(u3, 3), encodePacketNumber(33_769, 1000).len);
    try std.testing.expectEqual(@as(u3, 3), encodePacketNumber(8_389_608, 1000).len);
    try std.testing.expectEqual(@as(u3, 4), encodePacketNumber(8_389_609, 1000).len);

    const null_cases = [_]u64{ 0, 1, 63, 64, 127, 128, 255, 256, 32_767, 32_768, 8_388_607, 8_388_608, 2_147_483_648 };
    for (null_cases) |full| {
        const enc = encodePacketNumber(full, null);
        try std.testing.expectEqual(full, try decodePacketNumber(null, encodedValue(enc), enc.len));
    }

    const enc1 = encodePacketNumber(0xfffe, 0xfffd);
    try std.testing.expectEqual(@as(u3, 1), enc1.len);
    try std.testing.expectEqual(@as(u64, 0xfffe), try decodePacketNumber(0xfffd, encodedValue(enc1), enc1.len));
    const enc1b = encodePacketNumber(0x12345678, 0x12345679);
    try std.testing.expectEqual(@as(u3, 1), enc1b.len);
    try std.testing.expectEqual(@as(u64, 0x12345678), try decodePacketNumber(0x12345679, encodedValue(enc1b), enc1b.len));

    const enc2 = encodePacketNumber(0x10000, 0xff00);
    try std.testing.expectEqual(@as(u3, 2), enc2.len);
    try std.testing.expectEqual(@as(u64, 0x10000), try decodePacketNumber(0xff00, encodedValue(enc2), enc2.len));

    const enc3 = encodePacketNumber(0x0100_0000, 0x00ff_0000);
    try std.testing.expectEqual(@as(u3, 3), enc3.len);
    try std.testing.expectEqual(@as(u64, 0x0100_0000), try decodePacketNumber(0x00ff_0000, encodedValue(enc3), enc3.len));

    const enc4 = encodePacketNumber(0x1_0000_0000, 0xf6ff_ffff);
    try std.testing.expectEqual(@as(u3, 4), enc4.len);
    try std.testing.expectEqual(@as(u64, 0x1_0000_0000), try decodePacketNumber(0xf6ff_ffff, encodedValue(enc4), enc4.len));

    const rfc = encodePacketNumber(0xa82f9b32, 0xa82f30ea);
    try std.testing.expectEqual(@as(u3, 2), rfc.len);
    try std.testing.expectEqual(@as(u64, 0x9b32), encodedValue(rfc));
    try std.testing.expectEqual(@as(u64, 0xa82f9b32), try decodePacketNumber(0xa82f30ea, 0x9b32, rfc.len));

    try std.testing.expectError(error.InvalidFrame, decodePacketNumber(null, 0, 0));
    try std.testing.expectError(error.InvalidFrame, decodePacketNumber(null, 0, 5));
    try std.testing.expectError(error.InvalidFrame, decodePacketNumber(null, 0, 7));
}

test "ack range set insert merge cap serialize" {
    var set = AckRangeSet{};
    try std.testing.expectEqual(@as(?u64, null), set.largest());
    try std.testing.expectEqual(@as(usize, 0), set.count());
    var buf: [256]u8 = undefined;
    try std.testing.expectError(error.InvalidFrame, set.serialize(&buf));

    try set.insert(5);
    try set.insert(3);
    try set.insert(4);
    try set.insert(3);
    try std.testing.expectEqual(@as(?u64, 5), set.largest());
    try std.testing.expectEqual(@as(usize, 1), set.count());

    try set.insert(7);
    try std.testing.expectEqual(@as(usize, 2), set.count());
    try set.insert(6);
    try std.testing.expectEqual(@as(usize, 1), set.count());
    try std.testing.expectEqual(@as(?u64, 7), set.largest());

    try set.insert(10);
    try set.insert(12);
    try set.insert(11);
    try std.testing.expectEqual(@as(usize, 2), set.count());
    try std.testing.expectEqual(@as(?u64, 12), set.largest());

    buf[0] = 0x02;
    const written = try set.serialize(buf[1..]);
    try std.testing.expectEqual(@as(usize, 6), written);
    var pos: usize = 0;
    const decoded = try frame.decode(buf[0 .. 1 + written], &pos);
    try std.testing.expectEqual(@as(usize, 1 + written), pos);
    const ack = decoded.ack;
    try std.testing.expectEqual(@as(u64, 12), ack.largest_ack);
    try std.testing.expectEqual(@as(u64, 0), ack.ack_delay);
    try std.testing.expectEqual(@as(u64, 1), ack.range_count);
    try std.testing.expectEqual(@as(u64, 2), ack.first_ack_range);
    const first_ack_range = try ack.firstRange();
    try std.testing.expectEqual(@as(u64, 10), first_ack_range.smallest);
    try std.testing.expectEqual(@as(u64, 12), first_ack_range.largest);
    var it = try ack.iterator();
    const r1 = (try it.next()).?;
    try std.testing.expectEqual(@as(u64, 3), r1.smallest);
    try std.testing.expectEqual(@as(u64, 7), r1.largest);
    try std.testing.expect((try it.next()) == null);

    var small: [2]u8 = undefined;
    try std.testing.expectError(error.Truncated, set.serialize(&small));

    var cap = AckRangeSet{};
    var k: u64 = 0;
    while (k < max_ack_ranges) : (k += 1) {
        try cap.insert(k * 2);
    }
    try std.testing.expectEqual(@as(usize, max_ack_ranges), cap.count());
    try std.testing.expectEqual(@as(?u64, 126), cap.largest());
    try std.testing.expectError(error.TooManyAckRanges, cap.insert(128));
    try std.testing.expectEqual(@as(usize, max_ack_ranges), cap.count());
    try std.testing.expectEqual(@as(?u64, 126), cap.largest());
    try cap.insert(127);
    try std.testing.expectEqual(@as(?u64, 127), cap.largest());
    try cap.insert(128);
    try std.testing.expectEqual(@as(?u64, 128), cap.largest());
    try std.testing.expectEqual(@as(usize, max_ack_ranges), cap.count());
    try cap.insert(0);
    try cap.insert(1);
    try std.testing.expectEqual(@as(usize, max_ack_ranges - 1), cap.count());
    try std.testing.expectEqual(@as(?u64, 128), cap.largest());

    buf[0] = 0x02;
    const cap_written = try cap.serialize(buf[1..]);
    var cap_pos: usize = 0;
    const cap_decoded = try frame.decode(buf[0 .. 1 + cap_written], &cap_pos);
    const cap_ack = cap_decoded.ack;
    try std.testing.expectEqual(@as(u64, 128), cap_ack.largest_ack);
    try std.testing.expectEqual(@as(u64, max_ack_ranges - 2), cap_ack.range_count);
    const cap_first = try cap_ack.firstRange();
    try std.testing.expectEqual(@as(u64, 126), cap_first.smallest);
    try std.testing.expectEqual(@as(u64, 128), cap_first.largest);
    var cap_it = try cap_ack.iterator();
    var seen: usize = 0;
    var last: frame.AckRange = .{ .smallest = 0, .largest = 0 };
    while (try cap_it.next()) |r| {
        seen += 1;
        last = r;
    }
    try std.testing.expectEqual(@as(usize, max_ack_ranges - 2), seen);
    try std.testing.expectEqual(@as(u64, 0), last.smallest);
    try std.testing.expectEqual(@as(u64, 2), last.largest);
}

test "recovery rtt update and invalid ack no mutation" {
    var rec = Recovery{};
    try rec.onPacketSent(.application, .{ .pn = 0, .sent_at_ns = 0, .size = 1200, .ack_eliciting = true, .in_flight = true });
    const r0 = try rec.onAckFrame(.application, makeAck(0, 0, 0, &.{}), 100_000_000);
    try std.testing.expectEqual(@as(usize, 1), r0.acked_count);
    try std.testing.expectEqual(@as(usize, 0), r0.lost_count);
    try std.testing.expectEqual(@as(u64, 0), r0.acked_pns[0]);
    try std.testing.expectEqual(@as(u64, 0), r0.acked_pns[1]);
    try std.testing.expectEqual(@as(u64, 0), r0.lost_pns[0]);
    try std.testing.expectEqual(@as(u64, 0), r0.acked_pns[max_loss_entries - 1]);
    try std.testing.expectEqual(@as(u64, 0), r0.lost_pns[max_loss_entries - 1]);
    try std.testing.expectEqual(@as(u64, 100_000_000), rec.latest_rtt_ns);
    try std.testing.expectEqual(@as(u64, 100_000_000), rec.min_rtt_ns.?);
    try std.testing.expectEqual(@as(u64, 100_000_000), rec.smoothed_rtt_ns);
    try std.testing.expectEqual(@as(u64, 50_000_000), rec.rttvar_ns);
    try std.testing.expectEqual(@as(usize, 13_200), rec.cwnd());
    try std.testing.expectEqual(@as(?u64, 0), rec.largestAcked(.application));
    try std.testing.expectEqual(@as(usize, 0), rec.bytesInFlight());

    const dup = try rec.onAckFrame(.application, makeAck(0, 0, 0, &.{}), 500_000_000);
    try std.testing.expectEqual(@as(usize, 0), dup.acked_count);
    try std.testing.expectEqual(@as(usize, 0), dup.lost_count);
    try std.testing.expectEqual(@as(u64, 100_000_000), rec.latest_rtt_ns);
    try std.testing.expectEqual(@as(u64, 100_000_000), rec.smoothed_rtt_ns);

    try rec.onPacketSent(.application, .{ .pn = 1, .sent_at_ns = 200_000_000, .size = 1200, .ack_eliciting = true, .in_flight = true });
    var ack1 = makeAck(1, 0, 0, &.{});
    ack1.ack_delay = 10_000;
    const r1 = try rec.onAckFrame(.application, ack1, 320_000_000);
    try std.testing.expectEqual(@as(usize, 1), r1.acked_count);
    try std.testing.expectEqual(@as(u64, 120_000_000), rec.latest_rtt_ns);
    try std.testing.expectEqual(@as(u64, 100_000_000), rec.min_rtt_ns.?);
    try std.testing.expectEqual(@as(u64, 40_000_000), rec.rttvar_ns);
    try std.testing.expectEqual(@as(u64, 101_250_000), rec.smoothed_rtt_ns);

    try rec.onPacketSent(.application, .{ .pn = 2, .sent_at_ns = 400_000_000, .size = 1200, .ack_eliciting = true, .in_flight = true });
    var ack2 = makeAck(2, 0, 0, &.{});
    ack2.ack_delay = std.math.maxInt(u64);
    const r2 = try rec.onAckFrame(.application, ack2, 420_000_000);
    try std.testing.expectEqual(@as(usize, 1), r2.acked_count);
    try std.testing.expectEqual(@as(u64, 20_000_000), rec.latest_rtt_ns);
    try std.testing.expectEqual(@as(u64, 20_000_000), rec.min_rtt_ns.?);
    try std.testing.expectEqual(@as(u64, 50_312_500), rec.rttvar_ns);
    try std.testing.expectEqual(@as(u64, 91_093_750), rec.smoothed_rtt_ns);

    var rec2 = Recovery{};
    try rec2.onPacketSent(.application, .{ .pn = 10, .sent_at_ns = 0, .size = 1200, .ack_eliciting = true, .in_flight = true });
    const before_bytes = rec2.bytesInFlight();
    const before_cwnd = rec2.cwnd();
    const before_smoothed = rec2.smoothed_rtt_ns;
    try std.testing.expectError(error.InvalidFrame, rec2.onAckFrame(.application, makeAck(5, 6, 0, &.{}), 10_000_000));
    try std.testing.expectEqual(@as(?u64, null), rec2.largestAcked(.application));
    try std.testing.expectEqual(before_bytes, rec2.bytesInFlight());
    try std.testing.expectEqual(before_cwnd, rec2.cwnd());
    try std.testing.expectEqual(before_smoothed, rec2.smoothed_rtt_ns);
    try std.testing.expectError(error.InvalidFrame, rec2.onAckFrame(.application, makeAck(5, 5, 1, &[_]u8{ 0, 0 }), 10_000_000));
    try std.testing.expectError(error.InvalidFrame, rec2.onAckFrame(.application, makeAck(5, 5, 0, &[_]u8{0}), 10_000_000));
    try std.testing.expectError(error.Truncated, rec2.onAckFrame(.application, makeAck(5, 0, 2, &[_]u8{ 0, 0 }), 10_000_000));
    try std.testing.expectEqual(before_bytes, rec2.bytesInFlight());
    try std.testing.expectEqual(before_cwnd, rec2.cwnd());
    try std.testing.expectEqual(before_smoothed, rec2.smoothed_rtt_ns);
    try std.testing.expectEqual(@as(?u64, null), rec2.largestAcked(.application));
    const good = try rec2.onAckFrame(.application, makeAck(10, 0, 0, &.{}), 20_000_000);
    try std.testing.expectEqual(@as(usize, 1), good.acked_count);
}

test "recovery packet loss threshold" {
    var rec = Recovery{};
    try rec.onPacketSent(.application, .{ .pn = 0, .sent_at_ns = 0, .size = 1200, .ack_eliciting = true, .in_flight = true });
    _ = try rec.onAckFrame(.application, makeAck(0, 0, 0, &.{}), 10_000_000);
    var pn: u64 = 1;
    while (pn <= 5) : (pn += 1) {
        try rec.onPacketSent(.application, .{ .pn = pn, .sent_at_ns = 100_000_000, .size = 1200, .ack_eliciting = true, .in_flight = true });
    }
    try std.testing.expectEqual(@as(usize, 6000), rec.bytesInFlight());
    try std.testing.expect(rec.canSend(7200));
    try std.testing.expect(!rec.canSend(7201));
    const res = try rec.onAckFrame(.application, makeAck(5, 0, 0, &.{}), 100_500_000);
    try std.testing.expectEqual(@as(usize, 1), res.acked_count);
    try std.testing.expectEqual(@as(u64, 5), res.acked_pns[0]);
    try std.testing.expectEqual(@as(usize, 2), res.lost_count);
    try std.testing.expectEqual(@as(u64, 1), res.lost_pns[0]);
    try std.testing.expectEqual(@as(u64, 2), res.lost_pns[1]);
    try std.testing.expectEqual(@as(usize, 2400), rec.bytesInFlight());
    try std.testing.expectEqual(@as(usize, 6600), rec.cwnd());
    try std.testing.expectEqual(@as(?u64, 5), rec.largestAcked(.application));
    try std.testing.expectEqual(@as(?u64, 100_000_000 + rec.lossDelayNs()), rec.pollDeadline(100_500_000));
    try std.testing.expect(rec.nextTimeout(100_500_000) == null);
    try expectTimeout(rec.nextTimeout(100_000_000 + rec.lossDelayNs()), .application, .loss_time, 100_000_000 + rec.lossDelayNs());
}

test "recovery time loss threshold and deadline" {
    var rec = Recovery{};
    try rec.onPacketSent(.application, .{ .pn = 0, .sent_at_ns = 0, .size = 1200, .ack_eliciting = true, .in_flight = true });
    _ = try rec.onAckFrame(.application, makeAck(0, 0, 0, &.{}), 10_000_000);
    try rec.onPacketSent(.application, .{ .pn = 1, .sent_at_ns = 20_000_000, .size = 1200, .ack_eliciting = true, .in_flight = true });
    try rec.onPacketSent(.application, .{ .pn = 2, .sent_at_ns = 21_500_000, .size = 1200, .ack_eliciting = true, .in_flight = true });
    try rec.onPacketSent(.application, .{ .pn = 3, .sent_at_ns = 30_000_000, .size = 1200, .ack_eliciting = true, .in_flight = true });
    const res = try rec.onAckFrame(.application, makeAck(3, 0, 0, &.{}), 31_500_000);
    try std.testing.expectEqual(@as(usize, 1), res.acked_count);
    try std.testing.expectEqual(@as(u64, 3), res.acked_pns[0]);
    try std.testing.expectEqual(@as(usize, 1), res.lost_count);
    try std.testing.expectEqual(@as(u64, 1), res.lost_pns[0]);
    try std.testing.expectEqual(@as(u64, 1_500_000), rec.latest_rtt_ns);
    try std.testing.expectEqual(@as(u64, 1_500_000), rec.min_rtt_ns.?);
    try std.testing.expectEqual(@as(u64, 5_875_000), rec.rttvar_ns);
    try std.testing.expectEqual(@as(u64, 8_937_500), rec.smoothed_rtt_ns);
    try std.testing.expectEqual(@as(u64, 10_054_687), rec.lossDelayNs());
    try std.testing.expectEqual(@as(usize, 1200), rec.bytesInFlight());
    try std.testing.expectEqual(@as(usize, 6600), rec.cwnd());
    try std.testing.expectEqual(@as(?u64, 31_554_687), rec.pollDeadline(31_500_000));
    try std.testing.expect(rec.nextTimeout(31_500_000) == null);
    try expectTimeout(rec.nextTimeout(31_554_687), .application, .loss_time, 31_554_687);

    try rec.onPacketSent(.application, .{ .pn = 4, .sent_at_ns = 31_600_000, .size = 1200, .ack_eliciting = true, .in_flight = true });
    const res2 = try rec.onAckFrame(.application, makeAck(4, 0, 0, &.{}), 41_600_000);
    try std.testing.expectEqual(@as(usize, 1), res2.acked_count);
    try std.testing.expectEqual(@as(u64, 4), res2.acked_pns[0]);
    try std.testing.expectEqual(@as(usize, 1), res2.lost_count);
    try std.testing.expectEqual(@as(u64, 2), res2.lost_pns[0]);
    try std.testing.expectEqual(@as(usize, 0), rec.bytesInFlight());
    try std.testing.expectEqual(@as(usize, 6818), rec.cwnd());
    try std.testing.expectEqual(@as(?u64, null), rec.pollDeadline(41_600_000));
    try std.testing.expect(rec.nextTimeout(41_600_000) == null);
}

test "recovery multi range ack" {
    var rec = Recovery{};
    var pn: u64 = 0;
    while (pn < 10) : (pn += 1) {
        try rec.onPacketSent(.application, .{ .pn = pn, .sent_at_ns = 100_000_000, .size = 1000, .ack_eliciting = true, .in_flight = true });
    }
    const res = try rec.onAckFrame(.application, makeAck(8, 1, 1, &[_]u8{ 1, 1 }), 100_000_000);
    try std.testing.expectEqual(@as(usize, 4), res.acked_count);
    try std.testing.expectEqual(@as(u64, 3), res.acked_pns[0]);
    try std.testing.expectEqual(@as(u64, 4), res.acked_pns[1]);
    try std.testing.expectEqual(@as(u64, 7), res.acked_pns[2]);
    try std.testing.expectEqual(@as(u64, 8), res.acked_pns[3]);
    try std.testing.expectEqual(@as(usize, 4), res.lost_count);
    try std.testing.expectEqual(@as(u64, 0), res.lost_pns[0]);
    try std.testing.expectEqual(@as(u64, 1), res.lost_pns[1]);
    try std.testing.expectEqual(@as(u64, 2), res.lost_pns[2]);
    try std.testing.expectEqual(@as(u64, 5), res.lost_pns[3]);
    try std.testing.expectEqual(@as(usize, 2000), rec.bytesInFlight());
    try std.testing.expectEqual(@as(usize, 6000), rec.cwnd());
    try std.testing.expectEqual(@as(?u64, 8), rec.largestAcked(.application));
}

test "recovery ack unknown and lost packets" {
    var rec = Recovery{};
    try rec.onPacketSent(.application, .{ .pn = 0, .sent_at_ns = 0, .size = 1200, .ack_eliciting = true, .in_flight = true });
    _ = try rec.onAckFrame(.application, makeAck(0, 0, 0, &.{}), 10_000_000);
    var pn: u64 = 1;
    while (pn <= 4) : (pn += 1) {
        try rec.onPacketSent(.application, .{ .pn = pn, .sent_at_ns = 100_000_000, .size = 1200, .ack_eliciting = true, .in_flight = true });
    }
    const first = try rec.onAckFrame(.application, makeAck(4, 0, 0, &.{}), 100_500_000);
    try std.testing.expectEqual(@as(usize, 1), first.acked_count);
    try std.testing.expectEqual(@as(usize, 1), first.lost_count);
    try std.testing.expectEqual(@as(u64, 1), first.lost_pns[0]);
    const bytes_after = rec.bytesInFlight();
    const cwnd_after = rec.cwnd();
    const lost_ack = try rec.onAckFrame(.application, makeAck(1, 0, 0, &.{}), 101_000_000);
    try std.testing.expectEqual(@as(usize, 0), lost_ack.acked_count);
    try std.testing.expectEqual(@as(usize, 0), lost_ack.lost_count);
    try std.testing.expectEqual(bytes_after, rec.bytesInFlight());
    try std.testing.expectEqual(cwnd_after, rec.cwnd());
    try std.testing.expectError(error.InvalidFrame, rec.onAckFrame(.application, makeAck(100, 0, 0, &.{}), 101_000_000));
    try std.testing.expectEqual(bytes_after, rec.bytesInFlight());
    try std.testing.expectEqual(cwnd_after, rec.cwnd());
    try std.testing.expectEqual(@as(?u64, 4), rec.largestAcked(.application));
}

test "recovery pto growth and probe scheduling" {
    var rec = Recovery{};
    try std.testing.expectEqual(@as(?u64, null), rec.pollDeadline(123));
    try std.testing.expect(rec.nextTimeout(123) == null);
    try rec.onPacketSent(.application, .{ .pn = 0, .sent_at_ns = 1_000_000_000, .size = 1200, .ack_eliciting = true, .in_flight = true });
    try std.testing.expectEqual(@as(?u64, 2_024_000_000), rec.pollDeadline(1_000_000_000));
    try std.testing.expect(rec.nextTimeout(1_000_000_000) == null);
    try expectTimeout(rec.nextTimeout(2_024_000_000), .application, .pto, 2_024_000_000);

    rec.markProbe(.application);
    try std.testing.expectEqual(@as(?u64, 3_048_000_000), rec.pollDeadline(1_000_000_000));
    try std.testing.expect(rec.nextTimeout(2_024_000_000) == null);
    try expectTimeout(rec.nextTimeout(3_048_000_000), .application, .pto, 3_048_000_000);

    rec.markProbe(.application);
    try std.testing.expectEqual(@as(u8, 2), rec.spaces[@backingInt(types.PacketNumberSpace.application)].pto_count);
    try std.testing.expectEqual(@as(?u64, 5_096_000_000), rec.pollDeadline(0));
    try std.testing.expectEqual(@as(?u64, 5_096_000_000), rec.pollDeadline(5_096_000_000));
    try expectTimeout(rec.nextTimeout(5_096_000_000), .application, .pto, 5_096_000_000);
    try std.testing.expectEqual(@as(?u64, 6_000_000_000), rec.pollDeadline(6_000_000_000));
    try expectTimeout(rec.nextTimeout(6_000_000_000), .application, .pto, 5_096_000_000);

    const res = try rec.onAckFrame(.application, makeAck(0, 0, 0, &.{}), 6_000_000_000);
    try std.testing.expectEqual(@as(usize, 1), res.acked_count);
    try std.testing.expectEqual(@as(u8, 0), rec.spaces[@backingInt(types.PacketNumberSpace.application)].pto_count);
    try std.testing.expectEqual(@as(?u64, null), rec.pollDeadline(6_000_000_000));
    try std.testing.expect(rec.nextTimeout(6_000_000_000) == null);

    try rec.onPacketSent(.application, .{ .pn = 1, .sent_at_ns = 7_000_000_000, .size = 1200, .ack_eliciting = true, .in_flight = true });
    try std.testing.expectEqual(@as(?u64, 22_025_000_000), rec.pollDeadline(7_000_000_000));
}

test "recovery probe scheduling across spaces" {
    var rec = Recovery{};
    try rec.onPacketSent(.initial, .{ .pn = 0, .sent_at_ns = 1_000_000_000, .size = 500, .ack_eliciting = true, .in_flight = true });
    try rec.onPacketSent(.handshake, .{ .pn = 0, .sent_at_ns = 2_000_000_000, .size = 500, .ack_eliciting = true, .in_flight = true });
    try rec.onPacketSent(.application, .{ .pn = 0, .sent_at_ns = 3_000_000_000, .size = 500, .ack_eliciting = true, .in_flight = true });
    try std.testing.expectEqual(@as(?u64, 1_999_000_000), rec.pollDeadline(0));
    try expectTimeout(rec.nextTimeout(1_999_000_000), .initial, .pto, 1_999_000_000);
    rec.markProbe(.initial);
    try std.testing.expectEqual(@as(?u64, 2_998_000_000), rec.pollDeadline(0));
    try expectTimeout(rec.nextTimeout(2_998_000_000), .initial, .pto, 2_998_000_000);
    rec.markProbe(.initial);
    try std.testing.expectEqual(@as(?u64, 2_999_000_000), rec.pollDeadline(0));
    try expectTimeout(rec.nextTimeout(2_999_000_000), .handshake, .pto, 2_999_000_000);
    rec.markProbe(.handshake);
    try std.testing.expectEqual(@as(?u64, 3_998_000_000), rec.pollDeadline(0));
    try expectTimeout(rec.nextTimeout(3_998_000_000), .handshake, .pto, 3_998_000_000);
    rec.markProbe(.handshake);
    try std.testing.expectEqual(@as(?u64, 4_024_000_000), rec.pollDeadline(0));
    try expectTimeout(rec.nextTimeout(4_024_000_000), .application, .pto, 4_024_000_000);
    rec.markProbe(.application);
    try std.testing.expectEqual(@as(?u64, 4_996_000_000), rec.pollDeadline(0));
    try expectTimeout(rec.nextTimeout(4_996_000_000), .initial, .pto, 4_996_000_000);
    rec.markProbe(.initial);
    try std.testing.expectEqual(@as(?u64, 5_048_000_000), rec.pollDeadline(0));
    try expectTimeout(rec.nextTimeout(5_048_000_000), .application, .pto, 5_048_000_000);
}

test "recovery cwnd slow start avoidance and min" {
    var rec = Recovery{};
    try std.testing.expectEqual(@as(usize, 12_000), rec.cwnd());
    try rec.onPacketSent(.application, .{ .pn = 0, .sent_at_ns = 0, .size = 1200, .ack_eliciting = true, .in_flight = true });
    _ = try rec.onAckFrame(.application, makeAck(0, 0, 0, &.{}), 10_000_000);
    try std.testing.expectEqual(@as(usize, 13_200), rec.cwnd());
    try rec.onPacketSent(.application, .{ .pn = 1, .sent_at_ns = 20_000_000, .size = 1200, .ack_eliciting = true, .in_flight = true });
    _ = try rec.onAckFrame(.application, makeAck(1, 0, 0, &.{}), 30_000_000);
    try std.testing.expectEqual(@as(usize, 14_400), rec.cwnd());

    var pn: u64 = 2;
    while (pn <= 6) : (pn += 1) {
        try rec.onPacketSent(.application, .{ .pn = pn, .sent_at_ns = 40_000_000, .size = 1200, .ack_eliciting = true, .in_flight = true });
    }
    const loss = try rec.onAckFrame(.application, makeAck(6, 0, 0, &.{}), 40_500_000);
    try std.testing.expectEqual(@as(usize, 2), loss.lost_count);
    try std.testing.expectEqual(@as(usize, 7200), rec.cwnd());
    try std.testing.expectEqual(@as(usize, 2400), rec.bytesInFlight());

    try rec.onPacketSent(.handshake, .{ .pn = 0, .sent_at_ns = 50_000_000, .size = 1200, .ack_eliciting = true, .in_flight = true });
    _ = try rec.onAckFrame(.handshake, makeAck(0, 0, 0, &.{}), 60_000_000);
    try std.testing.expectEqual(@as(usize, 7400), rec.cwnd());

    var floor_rec = Recovery{};
    var round: usize = 0;
    while (round < 4) : (round += 1) {
        var p: u64 = 0;
        while (p < 5) : (p += 1) {
            try floor_rec.onPacketSent(.application, .{ .pn = p, .sent_at_ns = @as(u64, round) * 1000, .size = 1200, .ack_eliciting = true, .in_flight = true });
        }
        const res = try floor_rec.onAckFrame(.application, makeAck(4, 0, 0, &.{}), @as(u64, round) * 1000);
        try std.testing.expectEqual(@as(usize, 2), res.lost_count);
        try std.testing.expectEqual(@as(usize, 1), res.acked_count);
        floor_rec.discardSpace(.application);
    }
    try std.testing.expectEqual(@as(usize, 2400), floor_rec.cwnd());
    try std.testing.expectEqual(@as(usize, 0), floor_rec.bytesInFlight());
    try std.testing.expect(floor_rec.canSend(2400));
    try std.testing.expect(!floor_rec.canSend(2401));
}

test "recovery bytes in flight invariants and capacity" {
    var rec = Recovery{};
    try rec.onPacketSent(.application, .{ .pn = 0, .sent_at_ns = 0, .size = 1000, .ack_eliciting = true, .in_flight = true });
    try rec.onPacketSent(.application, .{ .pn = 1, .sent_at_ns = 0, .size = 500, .ack_eliciting = true, .in_flight = false });
    try rec.onPacketSent(.application, .{ .pn = 2, .sent_at_ns = 0, .size = 200, .ack_eliciting = false, .in_flight = true });
    try rec.onPacketSent(.application, .{ .pn = 3, .sent_at_ns = 0, .size = 999, .ack_eliciting = false, .in_flight = false });
    try std.testing.expectEqual(@as(usize, 1200), rec.bytesInFlight());
    const acked = try rec.onAckFrame(.application, makeAck(3, 3, 0, &.{}), 1_000_000);
    try std.testing.expectEqual(@as(usize, 3), acked.acked_count);
    try std.testing.expectEqual(@as(u64, 0), acked.acked_pns[0]);
    try std.testing.expectEqual(@as(u64, 1), acked.acked_pns[1]);
    try std.testing.expectEqual(@as(u64, 2), acked.acked_pns[2]);
    try std.testing.expectEqual(@as(usize, 0), rec.bytesInFlight());
    try std.testing.expectEqual(@as(usize, 13_200), rec.cwnd());

    var cap_rec = Recovery{};
    var i: u64 = 0;
    while (i < max_tracked_packets) : (i += 1) {
        try cap_rec.onPacketSent(.application, .{ .pn = i, .sent_at_ns = 1000, .size = 1000, .ack_eliciting = true, .in_flight = true });
    }
    try std.testing.expectEqual(@as(usize, max_tracked_packets * 1000), cap_rec.bytesInFlight());
    try std.testing.expectError(error.TooManyInFlight, cap_rec.onPacketSent(.application, .{ .pn = 128, .sent_at_ns = 1000, .size = 1000, .ack_eliciting = true, .in_flight = true }));
    try std.testing.expectEqual(@as(usize, max_tracked_packets * 1000), cap_rec.bytesInFlight());
    try cap_rec.onPacketSent(.application, .{ .pn = 999, .sent_at_ns = 1000, .size = 500, .ack_eliciting = false, .in_flight = false });
    try std.testing.expectEqual(@as(usize, max_tracked_packets * 1000), cap_rec.bytesInFlight());
    const freed = try cap_rec.onAckFrame(.application, makeAck(0, 0, 0, &.{}), 2000);
    try std.testing.expectEqual(@as(usize, 1), freed.acked_count);
    try std.testing.expectEqual(@as(usize, (max_tracked_packets - 1) * 1000), cap_rec.bytesInFlight());
    try cap_rec.onPacketSent(.application, .{ .pn = 128, .sent_at_ns = 2000, .size = 1000, .ack_eliciting = true, .in_flight = true });
    try std.testing.expectEqual(@as(usize, max_tracked_packets * 1000), cap_rec.bytesInFlight());
}

test "recovery discard space" {
    var rec = Recovery{};
    try rec.onPacketSent(.initial, .{ .pn = 0, .sent_at_ns = 0, .size = 1200, .ack_eliciting = true, .in_flight = true });
    try rec.onPacketSent(.handshake, .{ .pn = 0, .sent_at_ns = 0, .size = 800, .ack_eliciting = true, .in_flight = true });
    try rec.onPacketSent(.application, .{ .pn = 0, .sent_at_ns = 0, .size = 500, .ack_eliciting = true, .in_flight = true });
    try std.testing.expectEqual(@as(usize, 2500), rec.bytesInFlight());
    _ = try rec.onAckFrame(.handshake, makeAck(0, 0, 0, &.{}), 10_000_000);
    try std.testing.expectEqual(@as(?u64, 0), rec.largestAcked(.handshake));
    try std.testing.expectEqual(@as(usize, 1700), rec.bytesInFlight());
    try rec.onPacketSent(.handshake, .{ .pn = 1, .sent_at_ns = 20_000_000, .size = 700, .ack_eliciting = true, .in_flight = true });
    try std.testing.expectEqual(@as(usize, 2400), rec.bytesInFlight());
    rec.discardSpace(.handshake);
    try std.testing.expectEqual(@as(?u64, null), rec.largestAcked(.handshake));
    try std.testing.expectEqual(@as(usize, 1700), rec.bytesInFlight());
    const discarded_ack = try rec.onAckFrame(.handshake, makeAck(1, 0, 0, &.{}), 30_000_000);
    try std.testing.expectEqual(@as(usize, 0), discarded_ack.acked_count);
    try std.testing.expectEqual(@as(usize, 1700), rec.bytesInFlight());
    rec.discardSpace(.application);
    try std.testing.expectEqual(@as(usize, 1200), rec.bytesInFlight());
    rec.discardSpace(.initial);
    try std.testing.expectEqual(@as(usize, 0), rec.bytesInFlight());
    try std.testing.expectEqual(@as(?u64, null), rec.pollDeadline(0));

    var timer_rec = Recovery{};
    try timer_rec.onPacketSent(.handshake, .{ .pn = 0, .sent_at_ns = 0, .size = 800, .ack_eliciting = true, .in_flight = true });
    try std.testing.expectEqual(@as(?u64, 999_000_000), timer_rec.pollDeadline(0));
    timer_rec.discardSpace(.handshake);
    try std.testing.expectEqual(@as(?u64, null), timer_rec.pollDeadline(0));
    try std.testing.expect(timer_rec.nextTimeout(10_000_000_000) == null);
    try std.testing.expectEqual(@as(usize, 0), timer_rec.bytesInFlight());
}

test "recovery loss time timeout and pto scheduling" {
    var rec = Recovery{};
    try rec.onPacketSent(.application, .{ .pn = 0, .sent_at_ns = 0, .size = 1200, .ack_eliciting = true, .in_flight = true });
    _ = try rec.onAckFrame(.application, makeAck(0, 0, 0, &.{}), 100_000_000);
    try std.testing.expectEqual(@as(usize, 13_200), rec.cwnd());
    try rec.onPacketSent(.application, .{ .pn = 1, .sent_at_ns = 200_000_000, .size = 1200, .ack_eliciting = true, .in_flight = true });
    try rec.onPacketSent(.application, .{ .pn = 2, .sent_at_ns = 250_000_000, .size = 1200, .ack_eliciting = true, .in_flight = true });
    const acked = try rec.onAckFrame(.application, makeAck(2, 0, 0, &.{}), 260_000_000);
    try std.testing.expectEqual(@as(usize, 1), acked.acked_count);
    try std.testing.expectEqual(@as(usize, 0), acked.lost_count);
    try std.testing.expectEqual(@as(u64, 88_750_000), rec.smoothed_rtt_ns);
    try std.testing.expectEqual(@as(u64, 60_000_000), rec.rttvar_ns);
    try std.testing.expectEqual(@as(usize, 14_400), rec.cwnd());
    try rec.onPacketSent(.application, .{ .pn = 3, .sent_at_ns = 260_000_000, .size = 1200, .ack_eliciting = true, .in_flight = true });
    try std.testing.expectEqual(@as(usize, 2400), rec.bytesInFlight());
    try std.testing.expectEqual(@as(?u64, 299_843_750), rec.pollDeadline(0));
    try std.testing.expect(rec.nextTimeout(299_843_749) == null);
    try expectTimeout(rec.nextTimeout(299_843_750), .application, .loss_time, 299_843_750);

    const early = rec.onAckTimeout(299_843_749);
    try std.testing.expectEqual(@as(usize, 0), early.lost_count);
    try std.testing.expectEqual(@as(usize, 2400), rec.bytesInFlight());
    try std.testing.expectEqual(@as(usize, 14_400), rec.cwnd());
    try std.testing.expectEqual(@as(?u64, 299_843_750), rec.pollDeadline(0));

    const timed_out = rec.onAckTimeout(299_843_750);
    try std.testing.expectEqual(@as(usize, 1), timed_out.lost_count);
    try std.testing.expectEqual(@as(u64, 1), timed_out.lost_pns[0]);
    try std.testing.expectEqual(@as(u64, 0), timed_out.lost_pns[1]);
    try std.testing.expectEqual(@as(usize, 1200), rec.bytesInFlight());
    try std.testing.expectEqual(@as(usize, 7200), rec.cwnd());
    try std.testing.expectEqual(@as(?u64, null), rec.spaces[@backingInt(types.PacketNumberSpace.application)].loss_time_ns);
    try std.testing.expectEqual(@as(u64, 0), rec.spaces[@backingInt(types.PacketNumberSpace.application)].pto_count);
    try std.testing.expectEqual(@as(?u64, 613_750_000), rec.pollDeadline(299_843_750));
    try std.testing.expect(rec.nextTimeout(613_749_999) == null);
    try expectTimeout(rec.nextTimeout(613_750_000), .application, .pto, 613_750_000);

    rec.markProbe(.application);
    try std.testing.expectEqual(@as(?u64, 967_500_000), rec.pollDeadline(613_750_000));
    try expectTimeout(rec.nextTimeout(967_500_000), .application, .pto, 967_500_000);
    const pto_not_loss = rec.onAckTimeout(967_500_000);
    try std.testing.expectEqual(@as(usize, 0), pto_not_loss.lost_count);
    try std.testing.expectEqual(@as(usize, 1200), rec.bytesInFlight());
    try std.testing.expectEqual(@as(u8, 1), rec.spaces[@backingInt(types.PacketNumberSpace.application)].pto_count);
}

test "recovery duplicate ack loss detection and unsent rejection" {
    var rec = Recovery{};
    try rec.onPacketSent(.application, .{ .pn = 0, .sent_at_ns = 0, .size = 1200, .ack_eliciting = true, .in_flight = true });
    _ = try rec.onAckFrame(.application, makeAck(0, 0, 0, &.{}), 10_000_000);
    try rec.onPacketSent(.application, .{ .pn = 1, .sent_at_ns = 20_000_000, .size = 1200, .ack_eliciting = true, .in_flight = true });
    try rec.onPacketSent(.application, .{ .pn = 2, .sent_at_ns = 20_000_000, .size = 1200, .ack_eliciting = true, .in_flight = true });
    try rec.onPacketSent(.application, .{ .pn = 4, .sent_at_ns = 20_000_000, .size = 0, .ack_eliciting = false, .in_flight = false });
    rec.markProbe(.application);
    const cwnd_before = rec.cwnd();
    const res = try rec.onAckFrame(.application, makeAck(4, 0, 0, &.{}), 20_500_000);
    try std.testing.expectEqual(@as(usize, 0), res.acked_count);
    try std.testing.expectEqual(@as(usize, 1), res.lost_count);
    try std.testing.expectEqual(@as(u64, 1), res.lost_pns[0]);
    try std.testing.expectEqual(cwnd_before / 2, rec.cwnd());
    try std.testing.expectEqual(@as(usize, 1200), rec.bytesInFlight());
    try std.testing.expectEqual(@as(u8, 0), rec.spaces[@backingInt(types.PacketNumberSpace.application)].pto_count);
    try std.testing.expectEqual(@as(?u64, 4), rec.largestAcked(.application));
    try expectTimeout(rec.nextTimeout(31_250_000), .application, .loss_time, 31_250_000);

    const res2 = try rec.onAckFrame(.application, makeAck(4, 0, 0, &.{}), 31_250_000);
    try std.testing.expectEqual(@as(usize, 0), res2.acked_count);
    try std.testing.expectEqual(@as(usize, 1), res2.lost_count);
    try std.testing.expectEqual(@as(u64, 2), res2.lost_pns[0]);
    try std.testing.expectEqual(@as(usize, 0), rec.bytesInFlight());
    try std.testing.expectEqual(@as(usize, 6600), rec.cwnd());
    try std.testing.expectError(error.InvalidFrame, rec.onAckFrame(.application, makeAck(5, 0, 0, &.{}), 31_250_000));
    try std.testing.expectEqual(@as(?u64, 4), rec.largestAcked(.application));
}

test "recovery rtt sample requires largest acked ack eliciting" {
    var rec = Recovery{};
    try rec.onPacketSent(.application, .{ .pn = 0, .sent_at_ns = 0, .size = 1200, .ack_eliciting = true, .in_flight = true });
    try rec.onPacketSent(.application, .{ .pn = 1, .sent_at_ns = 10_000_000, .size = 1200, .ack_eliciting = false, .in_flight = true });
    const res = try rec.onAckFrame(.application, makeAck(1, 1, 0, &.{}), 100_000_000);
    try std.testing.expectEqual(@as(usize, 2), res.acked_count);
    try std.testing.expectEqual(@as(u64, 0), rec.latest_rtt_ns);
    try std.testing.expectEqual(@as(?u64, null), rec.min_rtt_ns);
    try std.testing.expectEqual(@as(u64, initial_rtt_ns), rec.smoothed_rtt_ns);
    try std.testing.expectEqual(@as(usize, 0), rec.bytesInFlight());
    try std.testing.expectEqual(@as(usize, 14_400), rec.cwnd());

    var rec2 = Recovery{};
    try rec2.onPacketSent(.application, .{ .pn = 0, .sent_at_ns = 0, .size = 1200, .ack_eliciting = true, .in_flight = true });
    try rec2.onPacketSent(.application, .{ .pn = 2, .sent_at_ns = 10_000_000, .size = 0, .ack_eliciting = false, .in_flight = false });
    const res2 = try rec2.onAckFrame(.application, makeAck(2, 2, 0, &.{}), 100_000_000);
    try std.testing.expectEqual(@as(usize, 1), res2.acked_count);
    try std.testing.expectEqual(@as(u64, 0), res2.acked_pns[0]);
    try std.testing.expectEqual(@as(u64, 0), rec2.latest_rtt_ns);
    try std.testing.expectEqual(@as(?u64, null), rec2.min_rtt_ns);
    try std.testing.expectEqual(@as(u64, initial_rtt_ns), rec2.smoothed_rtt_ns);

    var rec3 = Recovery{};
    try rec3.onPacketSent(.application, .{ .pn = 0, .sent_at_ns = 0, .size = 1200, .ack_eliciting = true, .in_flight = true });
    try rec3.onPacketSent(.application, .{ .pn = 1, .sent_at_ns = 10_000_000, .size = 1200, .ack_eliciting = false, .in_flight = true });
    try rec3.onPacketSent(.application, .{ .pn = 2, .sent_at_ns = 20_000_000, .size = 1200, .ack_eliciting = true, .in_flight = true });
    const res3 = try rec3.onAckFrame(.application, makeAck(2, 2, 0, &.{}), 100_000_000);
    try std.testing.expectEqual(@as(usize, 3), res3.acked_count);
    try std.testing.expectEqual(@as(u64, 80_000_000), rec3.latest_rtt_ns);
    try std.testing.expectEqual(@as(u64, 80_000_000), rec3.min_rtt_ns.?);
    try std.testing.expectEqual(@as(u64, 80_000_000), rec3.smoothed_rtt_ns);
}

test "recovery ack delay cap after handshake confirmation" {
    var rec = Recovery{};
    try rec.onPacketSent(.application, .{ .pn = 0, .sent_at_ns = 0, .size = 1200, .ack_eliciting = true, .in_flight = true });
    _ = try rec.onAckFrame(.application, makeAck(0, 0, 0, &.{}), 100_000_000);
    try std.testing.expectEqual(@as(u64, 100_000_000), rec.min_rtt_ns.?);
    try rec.onPacketSent(.application, .{ .pn = 1, .sent_at_ns = 200_000_000, .size = 1200, .ack_eliciting = true, .in_flight = true });
    var ack1 = makeAck(1, 0, 0, &.{});
    ack1.ack_delay = 100_000;
    _ = try rec.onAckFrame(.application, ack1, 500_000_000);
    try std.testing.expectEqual(@as(u64, 300_000_000), rec.latest_rtt_ns);
    try std.testing.expectEqual(@as(u64, 112_500_000), rec.smoothed_rtt_ns);
    try std.testing.expectEqual(@as(u64, 62_500_000), rec.rttvar_ns);
    rec.onHandshakeConfirmed();
    try std.testing.expect(rec.handshake_confirmed);
    try rec.onPacketSent(.application, .{ .pn = 2, .sent_at_ns = 600_000_000, .size = 1200, .ack_eliciting = true, .in_flight = true });
    var ack2 = makeAck(2, 0, 0, &.{});
    ack2.ack_delay = 100_000;
    _ = try rec.onAckFrame(.application, ack2, 900_000_000);
    try std.testing.expectEqual(@as(u64, 300_000_000), rec.latest_rtt_ns);
    try std.testing.expectEqual(@as(u64, 132_812_500), rec.smoothed_rtt_ns);
    try std.testing.expectEqual(@as(u64, 87_500_000), rec.rttvar_ns);
}

test "recovery timeout exposes earliest loss time or pto" {
    var rec = Recovery{};
    try rec.onPacketSent(.handshake, .{ .pn = 0, .sent_at_ns = 0, .size = 500, .ack_eliciting = true, .in_flight = true });
    try rec.onPacketSent(.application, .{ .pn = 0, .sent_at_ns = 0, .size = 1200, .ack_eliciting = true, .in_flight = true });
    _ = try rec.onAckFrame(.application, makeAck(0, 0, 0, &.{}), 10_000_000);
    try rec.onPacketSent(.application, .{ .pn = 1, .sent_at_ns = 1_000_000_000, .size = 1200, .ack_eliciting = true, .in_flight = true });
    try rec.onPacketSent(.application, .{ .pn = 2, .sent_at_ns = 1_000_000_000, .size = 1200, .ack_eliciting = true, .in_flight = true });
    _ = try rec.onAckFrame(.application, makeAck(2, 0, 0, &.{}), 1_001_000_000);
    try std.testing.expectEqual(@as(?u64, 1_009_984_375), rec.spaces[@backingInt(types.PacketNumberSpace.application)].loss_time_ns);
    try std.testing.expectEqual(@as(?u64, 32_875_000), rec.pollDeadline(0));
    try expectTimeout(rec.nextTimeout(32_875_000), .handshake, .pto, 32_875_000);
    const pto = rec.onAckTimeout(32_875_000);
    try std.testing.expectEqual(@as(usize, 0), pto.lost_count);
    rec.discardSpace(.handshake);
    try std.testing.expectEqual(@as(?u64, 1_009_984_375), rec.pollDeadline(1_000_000_000));
    try expectTimeout(rec.nextTimeout(1_009_984_375), .application, .loss_time, 1_009_984_375);
    const lost = rec.onAckTimeout(1_009_984_375);
    try std.testing.expectEqual(@as(usize, 1), lost.lost_count);
    try std.testing.expectEqual(@as(u64, 1), lost.lost_pns[0]);
}

test "recovery congestion period gates halving and growth" {
    var rec = Recovery{};
    try rec.onPacketSent(.application, .{ .pn = 0, .sent_at_ns = 0, .size = 1200, .ack_eliciting = true, .in_flight = true });
    _ = try rec.onAckFrame(.application, makeAck(0, 0, 0, &.{}), 10_000_000);
    try std.testing.expectEqual(@as(usize, 13_200), rec.cwnd());
    var pn: u64 = 1;
    while (pn <= 4) : (pn += 1) {
        try rec.onPacketSent(.application, .{ .pn = pn, .sent_at_ns = 20_000_000, .size = 1200, .ack_eliciting = true, .in_flight = true });
    }
    const first_loss = try rec.onAckFrame(.application, makeAck(4, 0, 0, &.{}), 20_500_000);
    try std.testing.expectEqual(@as(usize, 1), first_loss.lost_count);
    try std.testing.expectEqual(@as(u64, 1), first_loss.lost_pns[0]);
    try std.testing.expectEqual(@as(usize, 6600), rec.cwnd());
    try std.testing.expectEqual(@as(usize, 2400), rec.bytesInFlight());
    const old_ack = try rec.onAckFrame(.application, makeAck(3, 0, 0, &.{}), 21_000_000);
    try std.testing.expectEqual(@as(usize, 1), old_ack.acked_count);
    try std.testing.expectEqual(@as(usize, 6600), rec.cwnd());
    try std.testing.expectEqual(@as(usize, 1200), rec.bytesInFlight());
    try rec.onPacketSent(.application, .{ .pn = 5, .sent_at_ns = 30_000_000, .size = 1200, .ack_eliciting = true, .in_flight = true });
    const second_loss = try rec.onAckFrame(.application, makeAck(5, 0, 0, &.{}), 31_000_000);
    try std.testing.expectEqual(@as(usize, 1), second_loss.acked_count);
    try std.testing.expectEqual(@as(usize, 1), second_loss.lost_count);
    try std.testing.expectEqual(@as(u64, 2), second_loss.lost_pns[0]);
    try std.testing.expectEqual(@as(usize, 0), rec.bytesInFlight());
    try std.testing.expectEqual(@as(usize, 6818), rec.cwnd());
    var next_pn: u64 = 6;
    while (next_pn <= 9) : (next_pn += 1) {
        try rec.onPacketSent(.application, .{ .pn = next_pn, .sent_at_ns = 40_000_000, .size = 1200, .ack_eliciting = true, .in_flight = true });
    }
    const new_loss = try rec.onAckFrame(.application, makeAck(9, 0, 0, &.{}), 40_500_000);
    try std.testing.expectEqual(@as(usize, 1), new_loss.acked_count);
    try std.testing.expectEqual(@as(usize, 1), new_loss.lost_count);
    try std.testing.expectEqual(@as(u64, 6), new_loss.lost_pns[0]);
    try std.testing.expectEqual(@as(usize, 2400), rec.bytesInFlight());
    try std.testing.expectEqual(@as(usize, 3409), rec.cwnd());
}
