//! Versatile Message Transaction Protocol (VMTP) (`vmtp`) Layer 3 wire payload builder.
//!
//! Standard: RFC 1045 (IANA 81).

use alloc::vec::Vec;

use crate::ast::VmtpSpec;
use crate::builders::WireContext;

/// Builds a `vmtp` wire payload from `spec` and `payload_bytes`.
pub fn build_vmtp_payload(
    _ctx: &WireContext<'_>,
    spec: &VmtpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(28 + payload_bytes.len());
    body.extend_from_slice(&spec.clientid.unwrap_or(1).to_be_bytes());
    body.extend_from_slice(&spec.transid.unwrap_or(1).to_be_bytes());
    body.extend_from_slice(&spec.dlvrmask.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&spec.control.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&spec.code.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&[0u8; 4]);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
