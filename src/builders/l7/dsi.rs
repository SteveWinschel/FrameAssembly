//! Apple Data Stream Interface (DSI) (`dsi`) wire payload builder.
//!
//! Standard: Apple Filing Protocol Reference — DSI Framing (TCP 548).

use alloc::vec::Vec;

use crate::ast::DsiSpec;
use crate::builders::WireContext;

/// Default zero-modifier `dsi` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `dsi` wire payload from `spec` and `payload_bytes`.
pub fn build_dsi_payload(_ctx: &WireContext<'_>, spec: &DsiSpec, payload_bytes: &[u8]) -> Vec<u8> {
    if *spec == DsiSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let dsiflags = if spec.reply.unwrap_or(false) {
        1
    } else {
        spec.dsiflags.unwrap_or(0)
    };
    let dsicmd = spec.dsicmd.unwrap_or(3);
    let reqid = spec.reqid.unwrap_or(1);
    let erroff = spec.erroff.unwrap_or(0);
    let reserved = spec.reserved.unwrap_or(0);
    let serverquantum = spec.serverquantum.unwrap_or(0);
    let attnquantum = spec.attnquantum.unwrap_or(0);

    let mut body = Vec::with_capacity(16);
    if serverquantum != 0 {
        body.push(0x00);
        body.push(0x04);
        body.extend_from_slice(&serverquantum.to_be_bytes());
    }
    if attnquantum != 0 {
        body.push(0x01);
        body.push(0x04);
        body.extend_from_slice(&attnquantum.to_be_bytes());
    }
    if let Some(ref extra) = spec.bodyhex {
        body.extend_from_slice(extra);
    }
    if let Some(target_len) = spec.totallen
        && (target_len as usize) > body.len()
        && (target_len as usize) <= 65536
    {
        body.resize(target_len as usize, 0);
    }

    let mut out = Vec::with_capacity(16 + body.len() + payload_bytes.len());
    out.push(dsiflags);
    out.push(dsicmd);
    out.extend_from_slice(&reqid.to_be_bytes());
    out.extend_from_slice(&erroff.to_be_bytes());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&reserved.to_be_bytes());
    out.extend_from_slice(&body);
    out.extend_from_slice(payload_bytes);
    out
}
