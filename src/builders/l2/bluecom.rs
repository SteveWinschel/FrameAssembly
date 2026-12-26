//! Bachmann bluecom Real-Time Ethernet (`bluecom`) Layer 2 wire builder.
//!
//! Standard: Bachmann bluecom Real-Time Ethernet (EtherType 0x892D).

use alloc::vec::Vec;

use crate::ast::BluecomSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `bluecom` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `bluecom` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_bluecom_frame(
    ctx: &WireContext<'_>,
    spec: &BluecomSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(v) = spec.version {
        body[0] = v;
    }
    if let Some(v) = spec.format {
        body[1] = v;
    }
    if let Some(v) = spec.protflags {
        body[2] = v;
    }
    if let Some(v) = spec.segcode {
        body[3] = v;
    }
    if let Some(v) = spec.blocknb {
        body[4..6].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.auth {
        body[6] = v;
    }
    if let Some(v) = spec.sourceid {
        body[8..10].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.destid {
        body[10..12].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(data) = &spec.data {
        let len = data.len().min(34);
        body[12..12 + len].copy_from_slice(&data[..len]);
        if data.len() > 34 {
            body.extend_from_slice(&data[34..data.len().min(1400)]);
        }
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x892D,
        &body,
    ))
}
