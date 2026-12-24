//! WiMAX ASN Control Plane (`wimaxasncp`) wire payload builder.
//!
//! Standard: WiMAX Forum NWG Stage 3.

use crate::ast::WimaxasncpSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `wimaxasncp` wire payload from `spec` and `payload_bytes`.
pub fn build_wimaxasncp_payload(
    _ctx: &WireContext<'_>,
    spec: &WimaxasncpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(1);
    let flags = spec.flags.unwrap_or(0);
    let functype = spec.functype.unwrap_or(1);
    let mut opid = 1u8;
    if spec.req {
        opid = 1;
    }
    if spec.resp {
        opid = 2;
    }
    if let Some(o) = spec.opid {
        opid = o & 0x07;
    }
    let msgtype = spec.msgtype.unwrap_or(1) & 0x1F;
    let msid = spec.msid.unwrap_or([0, 0, 0, 0, 0, 1]);
    let tid = spec.tid.unwrap_or(0);

    let mut body = Vec::with_capacity(20 + payload_bytes.len());
    body.extend_from_slice(&[version, flags, functype, (opid << 5) | msgtype, 0, 0]);
    body.extend_from_slice(&msid);
    body.extend_from_slice(&tid.to_be_bytes());
    body.extend_from_slice(&[0u8; 6]);
    if let Some(ref tlvs) = spec.tlvs {
        body.extend_from_slice(tlvs);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    let total = body.len().min(usize::from(u16::MAX)) as u16;
    body[4..6].copy_from_slice(&total.to_be_bytes());
    body
}
