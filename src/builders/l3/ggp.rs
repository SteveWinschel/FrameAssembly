//! Gateway-to-Gateway Protocol (`ggp`) Layer 3 wire payload builder.
//!
//! Standard: RFC 823 (IANA 3).

use alloc::vec::Vec;

use crate::ast::GgpSpec;
use crate::builders::WireContext;

/// Builds a `ggp` wire payload from `spec` and `payload_bytes`.
pub fn build_ggp_payload(_ctx: &WireContext<'_>, spec: &GgpSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let mtype = spec.mtype.unwrap_or(8);
    let code = spec.code.unwrap_or(0);
    let updateseq = spec.updateseq.unwrap_or(0);
    let ggpdata = spec.ggpdata.as_deref().unwrap_or(&[]);
    let mut body = Vec::with_capacity(4 + ggpdata.len() + payload_bytes.len());
    body.push(mtype);
    body.push(code);
    body.extend_from_slice(&updateseq.to_be_bytes());
    body.extend_from_slice(ggpdata);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
