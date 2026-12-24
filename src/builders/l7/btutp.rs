//! uTorrent Transport Protocol (uTP) (`btutp`) Layer 7 wire payload builder.
//!
//! Standard: BEP 29 uTorrent Transport Protocol (uTP over UDP).

use alloc::vec::Vec;

use crate::ast::BtutpSpec;
use crate::builders::WireContext;

/// Builds a `btutp` wire payload from `spec` and `payload_bytes`.
pub fn build_btutp_payload(
    _ctx: &WireContext<'_>,
    spec: &BtutpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let utptype = spec.utptype.unwrap_or(4) & 0x0F;
    let ver = spec.ver.unwrap_or(1) & 0x0F;
    let ext = spec.ext.unwrap_or(0);
    let connid = spec.connid.unwrap_or(1234);
    let tsus = spec.tsus.unwrap_or(1000);
    let tsdiffus = spec.tsdiffus.unwrap_or(0);
    let wndsize = spec.wndsize.unwrap_or(65_536);
    let seqnr = spec.seqnr.unwrap_or(1);
    let acknr = spec.acknr.unwrap_or(0);
    let body_data = spec.body.as_deref().unwrap_or(&[]);

    let mut out = Vec::with_capacity(20 + body_data.len() + payload_bytes.len());
    out.push((utptype << 4) | ver);
    out.push(ext);
    out.extend_from_slice(&connid.to_be_bytes());
    out.extend_from_slice(&tsus.to_be_bytes());
    out.extend_from_slice(&tsdiffus.to_be_bytes());
    out.extend_from_slice(&wndsize.to_be_bytes());
    out.extend_from_slice(&seqnr.to_be_bytes());
    out.extend_from_slice(&acknr.to_be_bytes());
    out.extend_from_slice(body_data);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
