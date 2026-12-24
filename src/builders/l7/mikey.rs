//! Multimedia Internet KEYing (MIKEY) (`mikey`) wire payload builder.
//!
//! Standard: RFC 3830 (TCP/UDP `2269`).

use crate::ast::MikeySpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Parses a MIKEY data type keyword or numeric byte.
fn parse_datatype(val: &str) -> u8 {
    match val {
        "psk" => 0,
        "pskver" => 1,
        "pubkey" => 2,
        "pubkeyver" => 3,
        "dhinit" => 4,
        "dhresp" => 5,
        "error" => 6,
        other => other.parse::<u8>().unwrap_or(0),
    }
}

/// Builds a `mikey` wire payload from `spec` and `payload_bytes`.
pub fn build_mikey_payload(
    _ctx: &WireContext<'_>,
    spec: &MikeySpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(1);
    let datatype = spec.datatype.map_or(0, parse_datatype);
    let nextpayload = spec.nextpayload.unwrap_or(0);
    let vbit = u8::from(spec.vbit.unwrap_or(false));
    let prffunc = spec.prffunc.unwrap_or(0) & 0x7F;
    let csbid = spec.csbid.unwrap_or(0x1234_5678);
    let cscount = spec.cscount.unwrap_or(spec.ssrccount.unwrap_or(0));
    let csmaptype = spec.csmaptype.unwrap_or(0);
    let data = spec.data.as_deref().unwrap_or(&[]);

    let mut out = Vec::with_capacity(10 + data.len() + payload_bytes.len());
    out.push(version);
    out.push(datatype);
    out.push(nextpayload);
    out.push((vbit << 7) | prffunc);
    out.extend_from_slice(&csbid.to_be_bytes());
    out.push(cscount);
    out.push(csmaptype);
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}
