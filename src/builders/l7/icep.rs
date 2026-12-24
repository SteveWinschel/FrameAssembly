//! ZeroC IceP (`icep`) Layer 7 wire payload builder.
//!
//! Standard: ZeroC Ice Protocol Specification (IceP, TCP/UDP 4061).

use alloc::vec::Vec;

use crate::ast::IcepSpec;
use crate::builders::WireContext;

/// Builds an `icep` wire payload from `spec` and `payload_bytes`.
///
/// Note: `reqid`, `idname`, `operation`, and `opmode` are unused here because the 14-byte
/// `DEFAULT_BODY` carries only the IceP fixed header (`ValidateConnection`).
pub fn build_icep_payload(
    _ctx: &WireContext<'_>,
    spec: &IcepSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let protomajor = spec.protomajor.unwrap_or(1);
    let protominor = spec.protominor.unwrap_or(0);
    let encmajor = spec.encmajor.unwrap_or(1);
    let encminor = spec.encminor.unwrap_or(0);
    let msgtype = spec.msgtype.unwrap_or(3);
    let compression = spec.compression.unwrap_or(0);

    let mut out = Vec::with_capacity(14 + payload_bytes.len());
    out.extend_from_slice(b"IceP");
    out.push(protomajor);
    out.push(protominor);
    out.push(encmajor);
    out.push(encminor);
    out.push(msgtype);
    out.push(compression);
    out.extend_from_slice(&14u32.to_le_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
