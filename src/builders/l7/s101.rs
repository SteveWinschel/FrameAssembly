//! S101 (Ember+ Broadcast Control Framing) (`s101`) wire payload builder.
//!
//! Standard: Lawo Ember+ S101 Framing (TCP `9000`, CRC-16/X-25 LE).

use crate::ast::S101Spec;
use crate::builders::WireContext;
use crate::builders::carriers::crc16_x25;
use alloc::vec::Vec;

/// Parses an S101 message type keyword or numeric byte.
fn parse_msgtype(val: &str) -> u8 {
    match val {
        "ember" => 0x0E,
        other => other.parse::<u8>().unwrap_or(0x0E),
    }
}

/// Parses an S101 command keyword or numeric byte.
fn parse_cmd(val: &str) -> u8 {
    match val {
        "emberdata" => 0x00,
        "keepalivereq" => 0x01,
        "keepaliversp" => 0x02,
        other => other.parse::<u8>().unwrap_or(0x01),
    }
}

/// Appends `byte` to `out` with S101 byte stuffing (`>= 0xF8` escaped as `0xF8, byte ^ 0x20`).
fn push_escaped(out: &mut Vec<u8>, byte: u8) {
    if byte >= 0xF8 {
        out.push(0xF8);
        out.push(byte ^ 0x20);
    } else {
        out.push(byte);
    }
}

/// Builds an `s101` wire payload from `spec` and `payload_bytes`.
pub fn build_s101_payload(
    _ctx: &WireContext<'_>,
    spec: &S101Spec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let slot = spec.slot.unwrap_or(0);
    let msgtype = spec.msgtype.map_or(0x0E, parse_msgtype);
    let cmd = spec.cmd.map_or(0x01, parse_cmd);
    let version = spec.version.unwrap_or(1);
    let glow = spec.glow.as_deref().unwrap_or(&[]);

    let mut raw = Vec::with_capacity(8 + glow.len());
    raw.push(slot);
    raw.push(msgtype);
    raw.push(cmd);
    raw.push(version);
    if cmd == 0x00
        || !glow.is_empty()
        || spec.flags.is_some()
        || spec.dtd.is_some()
        || spec.appminor.is_some()
        || spec.appmajor.is_some()
    {
        raw.push(spec.flags.unwrap_or(192));
        raw.push(spec.dtd.unwrap_or(1));
        raw.push(spec.appminor.unwrap_or(1));
        raw.push(spec.appmajor.unwrap_or(2));
        raw.extend_from_slice(glow);
    }

    let mut crc = crc16_x25(&raw);
    if spec.badcrc.unwrap_or(false) {
        crc ^= 0xFFFF;
    }

    let mut out = Vec::with_capacity(raw.len() + 6 + payload_bytes.len());
    out.push(0xFE);
    for &b in &raw {
        push_escaped(&mut out, b);
    }
    for b in crc.to_le_bytes() {
        push_escaped(&mut out, b);
    }
    out.push(0xFF);
    out.extend_from_slice(payload_bytes);
    out
}
