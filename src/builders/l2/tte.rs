//! TTEthernet (SAE AS6802 Protocol Control Frame) (`tte`) Layer 2 wire builder.
//!
//! Standard: SAE AS6802 (`EtherType = 0x891D`).

use crate::ast::TteSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Default zero-modifier `tte` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Parses a TTE PCF type keyword or numeric byte.
fn parse_pcftype(val: &str) -> u8 {
    match val {
        "unknown" => 1,
        "in" => 2,
        "cs" => 4,
        "ca" => 8,
        other => other.parse::<u8>().unwrap_or(1),
    }
}

/// Builds a `tte` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_tte_frame(
    ctx: &WireContext<'_>,
    spec: &TteSpec<'_>,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut dst_mac = ctx.dst_mac;
    if spec.constfield.is_some() || spec.ctid.is_some() {
        let cf = spec.constfield.unwrap_or(33_554_432).to_be_bytes();
        let ct = spec.ctid.unwrap_or(2).to_be_bytes();
        dst_mac = [cf[0], cf[1], cf[2], cf[3], ct[0], ct[1]];
    }

    let cycle = spec.cycle.unwrap_or(16_909_060);
    let membership = spec.membership.unwrap_or(84_281_096);
    let syncprio = spec.syncprio.unwrap_or(0);
    let syncdomain = spec.syncdomain.unwrap_or(0);
    let pcftype = spec.pcftype.map_or(1, parse_pcftype);
    let pad = spec.pad.unwrap_or(0);
    let transclock = spec.transclock.unwrap_or(0);
    let res = spec.reserved.as_deref();

    let mut body =
        Vec::with_capacity(28 + res.map_or(0, |r| r.len().saturating_sub(6)) + payload_bytes.len());
    body.extend_from_slice(&cycle.to_be_bytes());
    body.extend_from_slice(&membership.to_be_bytes());
    body.push(syncprio);
    body.push(syncdomain);
    body.push(0x00);
    body.push(pcftype);
    body.extend_from_slice(&pad.to_be_bytes());
    body.extend_from_slice(&transclock.to_be_bytes());
    if let Some(r) = res {
        if r.len() == 12 && r.iter().all(|&b| b == 0) {
            body.resize(28, 0);
        } else {
            // Keep at least 28B total (6 trailing bytes after 22B fixed prefix if empty).
            let take = r.len().min(46);
            body.extend_from_slice(&r[..take]);
            if body.len() < 28 {
                body.resize(28, 0);
            }
        }
    } else {
        body.resize(28, 0);
    }
    body.extend_from_slice(payload_bytes);

    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x891D,
        &body,
    ))
}
