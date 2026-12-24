//! ENTTEC DMX-over-Ethernet (ESP) (`enttec`) wire payload builder.
//!
//! Standard: ENTTEC Ethernet Serial Protocol (UDP `3333`).

use crate::ast::EnttecSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Default DMX512 channel bytes (`ff804000`).
const DEFAULT_DMX: &[u8] = &[0xFF, 0x80, 0x40, 0x00];

/// Parses an ENTTEC ESP 4-byte head keyword or numeric `u32`.
fn parse_head(val: &str) -> [u8; 4] {
    match val {
        "dmxdata" => *b"ESDD",
        "poll" => *b"ESPP",
        "pollreply" => *b"ESPR",
        other => other.parse::<u32>().map_or(*b"ESDD", u32::to_be_bytes),
    }
}

/// Parses a colon-separated MAC string safely without panics.
fn parse_mac_safe(val: &str) -> [u8; 6] {
    let default = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    let mut out = default;
    let mut idx = 0usize;
    for part in val.split(':') {
        if idx >= 6 {
            return default;
        }
        if let Ok(b) = u8::from_str_radix(part, 16) {
            out[idx] = b;
            idx += 1;
        } else {
            return default;
        }
    }
    if idx == 6 { out } else { default }
}

/// Builds an `enttec` wire payload from `spec` and `payload_bytes`.
pub fn build_enttec_payload(
    _ctx: &WireContext<'_>,
    spec: &EnttecSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let head = spec.head.map_or(*b"ESDD", parse_head);
    let mut out = Vec::with_capacity(32 + payload_bytes.len());
    out.extend_from_slice(&head);
    match &head {
        b"ESPP" => {
            out.push(spec.replytype.unwrap_or(0));
        }
        b"ESPR" => {
            out.extend_from_slice(
                &spec
                    .nodemac
                    .map_or([0x02, 0x00, 0x00, 0x00, 0x00, 0x01], parse_mac_safe),
            );
            out.extend_from_slice(&spec.nodetype.unwrap_or(0).to_be_bytes());
            out.push(spec.version.unwrap_or(1));
            out.push(spec.switches.unwrap_or(0));
        }
        _ => {
            let universe = spec.universe.unwrap_or(0);
            let startcode = spec.startcode.unwrap_or(0);
            let datatype = match spec.datatype.unwrap_or("raw") {
                "rle" => 1u8,
                "raw" => 0u8,
                other => other.parse::<u8>().unwrap_or(0),
            };
            let dmx = spec.dmx.as_deref().unwrap_or(DEFAULT_DMX);
            out.push(universe);
            out.push(startcode);
            out.push(datatype);
            out.extend_from_slice(&(dmx.len().min(512) as u16).to_be_bytes());
            out.extend_from_slice(&dmx[..dmx.len().min(512)]);
        }
    }
    out.extend_from_slice(payload_bytes);
    out
}
