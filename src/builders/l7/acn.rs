//! Architecture for Control Networks (sACN/SDT) (`acn`) Layer 7 wire payload builder.
//!
//! Standard: ANSI E1.17 ACN / E1.31 sACN (UDP 5568).

use alloc::vec::Vec;

use crate::ast::AcnSpec;
use crate::builders::WireContext;

/// Default 16-byte Component Identifier UUID.
pub(crate) const DEFAULT_CID: &[u8] = &[0x01; 16];

/// Builds an `acn` wire payload from `spec` and `payload_bytes`.
pub fn build_acn_payload(
    _ctx: &WireContext<'_>,
    spec: &AcnSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let preamble = spec.preamble.unwrap_or(16);
    let postamble = spec.postamble.unwrap_or(0);
    let mut pid = [0u8; 12];
    let pid_bytes = spec.acnpid.unwrap_or("ASC-E1.17").as_bytes();
    let copy_len = pid_bytes.len().min(12);
    pid[..copy_len].copy_from_slice(&pid_bytes[..copy_len]);
    let flags = spec.flags.unwrap_or(0x70) & 0xF0;
    let body_data = spec.body.as_deref().unwrap_or(&[]);
    let pdulen = spec
        .pdulen
        .unwrap_or_else(|| u16::try_from(22usize.saturating_add(body_data.len())).unwrap_or(4095));
    let flags_len = (u16::from(flags) << 8) | (pdulen & 0x0FFF);
    let vector = spec.vector.unwrap_or(4);
    let mut cid = [0x01u8; 16];
    if let Some(c) = spec.cid.as_deref()
        && c.len() == 16
    {
        cid.copy_from_slice(c);
    }

    let mut out = Vec::with_capacity(38 + body_data.len() + payload_bytes.len());
    out.extend_from_slice(&preamble.to_be_bytes());
    out.extend_from_slice(&postamble.to_be_bytes());
    out.extend_from_slice(&pid);
    out.extend_from_slice(&flags_len.to_be_bytes());
    out.extend_from_slice(&vector.to_be_bytes());
    out.extend_from_slice(&cid);
    out.extend_from_slice(body_data);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
