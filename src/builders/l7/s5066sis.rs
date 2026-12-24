//! STANAG 5066 SIS Layer (`s5066sis`) wire payload builder.
//!
//! Standard: NATO STANAG 5066 Subnetwork Interface Sublayer (TCP `5066`).

use crate::ast::S5066sisSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Default trailing primitive body (9 zero bytes).
const DEFAULT_DATA: &[u8] = &[0; 9];

/// Parses a STANAG 5066 SIS PDU type keyword or numeric byte.
fn parse_pdutype(val: &str) -> u8 {
    match val {
        "bindreq" => 0x01,
        "bindacc" => 0x02,
        "bindrej" => 0x03,
        "unbindreq" => 0x04,
        "unbindind" => 0x05,
        "unidata" => 0x09,
        "expunidata" => 0x0A,
        other => other.parse::<u8>().unwrap_or(0x01),
    }
}

/// Builds a `s5066sis` wire payload from `spec` and `payload_bytes`.
pub fn build_s5066sis_payload(
    _ctx: &WireContext<'_>,
    spec: &S5066sisSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(0) & 0x0F;
    let pdutype = spec.pdutype.map_or(0x01, parse_pdutype);
    let sapid = spec.sapid.unwrap_or(0) & 0x0F;
    let rank = spec.rank.unwrap_or(1) & 0x0F;
    let txmode = spec.txmode.unwrap_or(0) & 0x0F;
    let confirm = spec.confirm.unwrap_or(0) & 0x03;
    let inorder = u8::from(spec.inorder.unwrap_or(false));
    let extended = u8::from(spec.extended.unwrap_or(false));
    let retries = spec.retries.unwrap_or(0) & 0x0F;
    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);

    let pdu_len = 3usize.saturating_add(data.len()).min(usize::from(u16::MAX)) as u16;
    let mut out = Vec::with_capacity(8 + data.len() + payload_bytes.len());
    out.extend_from_slice(&[0x90, 0xEB]);
    out.push((version << 4) | (extended << 3));
    out.extend_from_slice(&pdu_len.to_be_bytes());
    out.push(pdutype);
    out.push((sapid << 4) | rank);
    out.push((txmode << 4) | (confirm << 2) | (inorder << 1) | (retries & 1));
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}
