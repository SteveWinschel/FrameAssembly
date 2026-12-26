//! BSD Time Synchronization Protocol (timed) (`tsp`) Layer 7 wire payload builder.
//!
//! Standard: BSD timed(8) Time Synchronization Protocol (UDP 525).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::TspSpec;
use crate::builders::WireContext;

/// Default zero-modifier `tsp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x68, 0x6F, 0x73, 0x74,
    0x31, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Builds a `tsp` wire payload from `spec` and `payload_bytes`.
pub fn build_tsp_payload(
    _ctx: &WireContext<'_>,
    spec: &TspSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == TspSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let use_hopcnt = spec.hopcnt.is_some() && spec.sec.is_none() && spec.usec.is_none();
    let msg_type = spec.r#type.unwrap_or(if use_hopcnt { 18 } else { 1 });
    let mut pkt = [0u8; 28];
    pkt[0] = msg_type;
    pkt[1] = spec.version.unwrap_or(1);
    pkt[2..4].copy_from_slice(&spec.sequence.unwrap_or(0).to_be_bytes());
    if msg_type == 18 || use_hopcnt {
        pkt[4] = spec.hopcnt.unwrap_or(0);
    } else {
        pkt[4..8].copy_from_slice(&spec.sec.unwrap_or(0).to_be_bytes());
        pkt[8..12].copy_from_slice(&spec.usec.unwrap_or(0).to_be_bytes());
    }
    let host = spec
        .hostname
        .map(dec)
        .unwrap_or_else(|| String::from("host1"));
    let hb = host.as_bytes();
    let hn = hb.len().min(16);
    pkt[12..12 + hn].copy_from_slice(&hb[..hn]);

    let mut out = Vec::with_capacity(28 + payload_bytes.len());
    out.extend_from_slice(&pkt);
    out.extend_from_slice(payload_bytes);
    out
}
