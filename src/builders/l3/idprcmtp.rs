//! IDPR Control Message Transport Protocol (`idprcmtp`) Layer 3 wire payload builder.
//!
//! Standard: RFC 1479 (IANA 38).

use alloc::vec::Vec;

use crate::ast::IdprcmtpSpec;
use crate::builders::WireContext;

/// Builds a `idprcmtp` wire payload from `spec` and `payload_bytes`.
pub fn build_idprcmtp_payload(
    _ctx: &WireContext<'_>,
    spec: &IdprcmtpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(1);
    let mtype = spec.mtype.unwrap_or(0);
    let msglen = spec.msglen.unwrap_or(12);
    let seqnum = spec.seqnum.unwrap_or(1);
    let acknum32 = spec.acknum32.unwrap_or(0);
    let mut body = Vec::with_capacity(12 + payload_bytes.len());
    body.push(version);
    body.push(mtype);
    body.extend_from_slice(&msglen.to_be_bytes());
    body.extend_from_slice(&seqnum.to_be_bytes());
    body.extend_from_slice(&acknum32.to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
