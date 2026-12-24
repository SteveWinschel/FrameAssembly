//! Host Monitoring Protocol (HMP) (`hmp`) Layer 3 wire payload builder.
//!
//! Standard: RFC 869 (IANA 20).

use alloc::vec::Vec;

use crate::ast::HmpSpec;
use crate::builders::WireContext;

/// Builds a `hmp` wire payload from `spec` and `payload_bytes`.
pub fn build_hmp_payload(_ctx: &WireContext<'_>, spec: &HmpSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let mtype = spec.mtype.unwrap_or(1);
    let version = spec.version.unwrap_or(0);
    let seqnum = spec.seqnum.unwrap_or(0);
    let hmpdata = spec.hmpdata.as_deref().unwrap_or(&[]);
    let mut body = Vec::with_capacity(4 + hmpdata.len() + payload_bytes.len());
    body.push(mtype);
    body.push(version);
    body.extend_from_slice(&seqnum.to_be_bytes());
    body.extend_from_slice(hmpdata);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
