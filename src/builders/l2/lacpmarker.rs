//! IEEE 802.3ad Link Aggregation Marker Protocol (`lacpmarker`) Layer 2 wire builder.
//!
//! Standard: IEEE 802.1AX / 802.3ad (`EtherType = 0x8809`, subtype `0x02`).

use crate::ast::LacpmarkerSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Parses a Marker TLV type keyword or numeric byte.
fn parse_tlvtype(val: &str) -> u8 {
    match val {
        "info" => 1,
        "response" => 2,
        other => other.parse::<u8>().unwrap_or(1),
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

/// Builds a `lacpmarker` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_lacpmarker_frame(
    ctx: &WireContext<'_>,
    spec: &LacpmarkerSpec<'_>,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let subtype = spec.subtype.unwrap_or(2);
    let version = spec.version.unwrap_or(1);
    let tlvtype = spec.tlvtype.map_or(1, parse_tlvtype);
    let reqport = spec.reqport.unwrap_or(1);
    let reqsys = spec
        .reqsys
        .map_or([0x02, 0x00, 0x00, 0x00, 0x00, 0x01], parse_mac_safe);
    let reqtxid = spec.reqtxid.unwrap_or(1);
    let pad = spec.pad.unwrap_or(0);
    let termtype = spec.termtype.unwrap_or(0);
    let termlen = spec.termlen.unwrap_or(0);
    let reservedlen = usize::from(spec.reservedlen.unwrap_or(90).min(90));

    let mut body = Vec::with_capacity(20 + reservedlen + payload_bytes.len());
    body.push(subtype);
    body.push(version);
    body.push(tlvtype);
    body.push(0x10);
    body.extend_from_slice(&reqport.to_be_bytes());
    body.extend_from_slice(&reqsys);
    body.extend_from_slice(&reqtxid.to_be_bytes());
    body.extend_from_slice(&pad.to_be_bytes());
    body.push(termtype);
    body.push(termlen);
    body.resize(20 + reservedlen, 0);
    body.extend_from_slice(payload_bytes);

    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x8809,
        &body,
    ))
}
