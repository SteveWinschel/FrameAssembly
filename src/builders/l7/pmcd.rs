//! Performance Co-Pilot Daemon (PCP pmcd) (`pmcd`) wire payload builder.
//!
//! Standard: Performance Co-Pilot PDU Wire Protocol (TCP `44321`).

use crate::ast::PmcdSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Parses a PCP `pmcd` PDU type keyword or numeric `u32`.
fn parse_pdutype(val: &str) -> u32 {
    match val {
        "error" => 0x7000,
        "result" => 0x7001,
        "profile" => 0x7002,
        "fetch" => 0x7003,
        "descreq" => 0x7004,
        "desc" => 0x7005,
        "instancereq" => 0x7006,
        "instance" => 0x7007,
        "textreq" => 0x7008,
        "text" => 0x7009,
        "creds" => 0x700C,
        other => other.parse::<u32>().unwrap_or(0x7004),
    }
}

/// Builds a `pmcd` wire payload from `spec` and `payload_bytes`.
pub fn build_pmcd_payload(
    _ctx: &WireContext<'_>,
    spec: &PmcdSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let pdutype = spec.pdutype.map_or(0x7004, parse_pdutype);
    let fromid = spec.fromid.unwrap_or(0);
    let mut body = Vec::with_capacity(16);
    if let Some(d) = spec.data.as_deref().filter(|b| !b.is_empty()) {
        body.extend_from_slice(d);
    } else if pdutype == 0x7000 {
        body.extend_from_slice(&spec.errorcode.unwrap_or(-12361).to_be_bytes());
    } else if pdutype == 0x700C {
        body.extend_from_slice(&spec.credcount.unwrap_or(1).to_be_bytes());
        body.push(spec.credtype.unwrap_or(0));
        body.push(spec.credver.unwrap_or(0));
        body.extend_from_slice(&spec.features.unwrap_or(0).to_be_bytes());
    } else if spec.context.is_some_and(|c| c != 1) {
        body.extend_from_slice(&spec.context.unwrap_or(1).to_be_bytes());
    } else {
        body.extend_from_slice(&spec.pmid.unwrap_or(4_194_305).to_be_bytes());
    }

    let total_len = 12usize.saturating_add(body.len()) as u32;
    let mut out = Vec::with_capacity(total_len as usize + payload_bytes.len());
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(&pdutype.to_be_bytes());
    out.extend_from_slice(&fromid.to_be_bytes());
    out.extend_from_slice(&body);
    out.extend_from_slice(payload_bytes);
    out
}
