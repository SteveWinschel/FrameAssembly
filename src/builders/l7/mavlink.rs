//! MAVLink v2 (`mavlink`) wire payload builder.

use alloc::vec::Vec;

use crate::ast::MavlinkSpec;
use crate::builders::WireContext;

/// Computes the MAVLink v2 X.25 / MCRF4XX CRC-16 with `crc_extra` seed byte (`50` for HEARTBEAT).
pub(crate) fn mavlink_v2_crc(buf: &[u8], crc_extra: u8) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &b in buf.iter().chain(core::iter::once(&crc_extra)) {
        let mut tmp = b ^ (crc as u8);
        tmp ^= tmp << 4;
        crc = (crc >> 8) ^ (u16::from(tmp) << 8) ^ (u16::from(tmp) << 3) ^ (u16::from(tmp) >> 4);
    }
    crc
}

/// Builds a MAVLink v2 (`0xFD`) packet with X.25 CRC-16 trailer.
pub fn build_mavlink_payload(
    _ctx: &WireContext<'_>,
    spec: &MavlinkSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let seq = spec.seq.unwrap_or(0);
    let sysid = spec.sysid.unwrap_or(1);
    let compid = spec.compid.unwrap_or(1);
    let msgid = spec.msgid.unwrap_or(0) & 0x00FF_FFFF;
    let incompat = spec.incompat.unwrap_or(0);
    let compat = spec.compat.unwrap_or(0);
    let mavtype = spec.mavtype.unwrap_or(2);
    let autopilot = spec.autopilot.unwrap_or(3);
    let msg_le = msgid.to_le_bytes();

    let mut frame = Vec::with_capacity(21 + payload_bytes.len());
    frame.push(0xFD);
    frame.push(9); // HEARTBEAT payload length
    frame.push(incompat);
    frame.push(compat);
    frame.push(seq);
    frame.push(sysid);
    frame.push(compid);
    frame.extend_from_slice(&msg_le[0..3]);
    frame.extend_from_slice(&0u32.to_le_bytes()); // custom_mode
    frame.extend_from_slice(&[mavtype, autopilot, 0x00, 0x00, 0x03]);
    let crc_extra = if msgid == 0 { 50 } else { 0 };
    let crc = mavlink_v2_crc(&frame[1..], crc_extra);
    frame.extend_from_slice(&crc.to_le_bytes());
    frame.extend_from_slice(payload_bytes);
    frame
}
