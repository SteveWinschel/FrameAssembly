//! O-RAN Fronthaul CUS-Plane (eCPRI) (`oranfhcus`) Layer 2 wire builder.
//!
//! Standard: O-RAN.WG4.CUS.0 (over eCPRI EtherType 0xAEFE).

use alloc::vec::Vec;

use crate::ast::OranfhcusSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `oranfhcus` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x10, 0x02, 0x00, 0x14, 0x00, 0x00, 0x00, 0x80, 0x10, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `oranfhcus` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_oranfhcus_frame(
    ctx: &WireContext<'_>,
    spec: &OranfhcusSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(m) = spec.msgtype {
        body[1] = m;
    }
    if let Some(e) = spec.eaxc {
        let eb = e.to_be_bytes();
        body[4] = eb[0];
        body[5] = eb[1];
    }
    if let Some(f) = spec.frameid {
        body[9] = f;
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0xAEFE,
        &body,
    ))
}
