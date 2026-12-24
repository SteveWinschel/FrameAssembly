//! ETSI DVB-IPDC ESG Bootstrap (`dvbipdc`) wire payload builder.
//!
//! Standard: ETSI TS 102 471 / RFC 5775 ALC (UDP `9214`).

use crate::ast::DvbipdcSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Default 12-byte ALC trailing body.
const DEFAULT_DATA: &[u8] = &[0; 12];

/// Builds a `dvbipdc` wire payload from `spec` and `payload_bytes`.
pub fn build_dvbipdc_payload(
    _ctx: &WireContext<'_>,
    spec: &DvbipdcSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let alcver = spec.alcver.unwrap_or(1) & 0x0F;
    let cflag = spec.cflag.unwrap_or(0) & 0x03;
    let sflag = u8::from(spec.sflag.unwrap_or(false));
    let b0 = (alcver << 4) | (cflag << 2) | sflag;
    let oflag = spec.oflag.unwrap_or(0) & 0x03;
    let hflag = u8::from(spec.hflag.unwrap_or(false));
    let tflag = u8::from(spec.tflag.unwrap_or(false));
    let aflag = u8::from(spec.aflag.unwrap_or(false));
    let bflag = u8::from(spec.bflag.unwrap_or(false));
    let b1 = (oflag << 6) | (hflag << 5) | (tflag << 4) | (aflag << 1) | bflag;
    let hdrlen = spec.hdrlen.unwrap_or(0);
    let codepoint = spec.codepoint.unwrap_or(0);
    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);

    let mut out = Vec::with_capacity(4 + data.len() + payload_bytes.len());
    out.push(b0);
    out.push(b1);
    out.push(hdrlen);
    out.push(codepoint);
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}
