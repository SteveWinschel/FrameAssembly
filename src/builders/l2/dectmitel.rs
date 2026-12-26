//! Aastra/Mitel DECT-over-Ethernet (0xA000) (`dectmitel`) Layer 2 wire builder.
//!
//! Standard: Mitel DECT-over-Ethernet (EtherType 0xA000).

use alloc::vec::Vec;

use crate::ast::DectmitelSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `dectmitel` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `dectmitel` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_dectmitel_frame(
    ctx: &WireContext<'_>,
    spec: &DectmitelSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    if let Some(data) = &spec.dectdata {
        let len = data.len().min(46);
        body.extend_from_slice(&data[..len]);
        while body.len() < 46 {
            body.push(0);
        }
    } else {
        body.extend_from_slice(DEFAULT_BODY);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0xA000,
        &body,
    ))
}
