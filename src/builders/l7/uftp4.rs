//! UFTP v4 Multicast File Transfer (`uftp4`) wire payload builder.
//!
//! Standard: UFTP v4 Protocol Specification (IANA UDP 1044).

use alloc::vec::Vec;

use crate::ast::Uftp4Spec;
use crate::builders::WireContext;

/// Default zero-modifier `uftp4` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x40, 0x01, 0x00, 0x10, 0x0a, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `uftp4` wire payload from `spec` and `payload_bytes`.
pub fn build_uftp4_payload(
    _ctx: &WireContext<'_>,
    spec: &Uftp4Spec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == Uftp4Spec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let bodyhex = spec.bodyhex.as_deref().unwrap_or(&[]);
    let func = spec.func.unwrap_or(1);
    let mut out = DEFAULT_BODY.to_vec();
    out[0] = 0x40;
    out[1] = func;
    out[2..4].copy_from_slice(&spec.uftpseq.unwrap_or(16).to_be_bytes());
    out[4..8].copy_from_slice(&spec.srcid.unwrap_or(167_772_161).to_be_bytes());
    out[8..12].copy_from_slice(&spec.groupid.unwrap_or(1).to_be_bytes());
    out[12] = spec.groupinst.unwrap_or(0);
    out[13] = spec.grtt.unwrap_or(0);
    out[14..16].copy_from_slice(&spec.groupsize.unwrap_or(0).to_be_bytes());
    out[20] = func;
    out[21] = spec.hlen.unwrap_or(10);
    out[22] = spec.flags.unwrap_or(0);
    out[23] = spec.cctype.unwrap_or(0);
    if let Some(robust) = spec.robust
        && robust != 20
    {
        out[24] = robust;
    }
    out.extend_from_slice(bodyhex);
    out.extend_from_slice(payload_bytes);
    out
}
