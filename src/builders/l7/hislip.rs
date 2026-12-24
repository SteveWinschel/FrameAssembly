//! High-Speed LAN Instrument Protocol (HiSLIP) (`hislip`) wire payload builder.
//!
//! Standard: IVI-6.1 HiSLIP (TCP `4880`).

use crate::ast::HislipSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Maps a HiSLIP message type keyword or numeric byte to its wire ID.
fn parse_msgtype(val: &str) -> u8 {
    match val {
        "initialize" => 0,
        "initresp" => 1,
        "fatalerror" => 2,
        "error" => 3,
        "asyncinit" => 11,
        "asyncinitresp" => 12,
        "datalast" => 7,
        "data" => 6,
        "trigger" => 8,
        "clear" => 14,
        "lock" => 4,
        other => other.parse::<u8>().unwrap_or(0),
    }
}

/// Builds a `hislip` wire payload from `spec` and `payload_bytes`.
pub fn build_hislip_payload(
    _ctx: &WireContext<'_>,
    spec: &HislipSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let prologue = spec.prologue.unwrap_or("HS").as_bytes();
    let msgtype = spec.msgtype.map_or(0, parse_msgtype);
    let ctrlcode = spec.ctrlcode.unwrap_or(0);
    let param = if spec.msgid.is_some() {
        spec.msgid.unwrap_or(0)
    } else if spec.clientver.is_some() || spec.vendorid.is_some() {
        (u32::from(spec.clientver.unwrap_or(1)) << 16) | u32::from(spec.vendorid.unwrap_or(0))
    } else {
        spec.param.unwrap_or(0x0001_0000)
    };

    let body: &[u8] = if let Some(h) = spec.hexdata.as_deref().filter(|b| !b.is_empty()) {
        h
    } else if let Some(d) = spec.data.filter(|s| !s.is_empty()) {
        d.as_bytes()
    } else {
        spec.subaddr.unwrap_or("inst0").as_bytes()
    };

    let mut out = Vec::with_capacity(16 + body.len() + payload_bytes.len());
    out.push(prologue.first().copied().unwrap_or(b'H'));
    out.push(prologue.get(1).copied().unwrap_or(b'S'));
    out.push(msgtype);
    out.push(ctrlcode);
    out.extend_from_slice(&param.to_be_bytes());
    out.extend_from_slice(&(body.len() as u64).to_be_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(payload_bytes);
    out
}
