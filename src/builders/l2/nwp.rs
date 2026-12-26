//! Neighborhood Watch Protocol (`nwp`) Layer 2 wire builder.
//!
//! Standard: Neighborhood Watch Protocol (EtherType 0xC0DF, Wireshark packet-nwp.c).

use alloc::vec::Vec;

use crate::ast::NwpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `nwp` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x01, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds an `nwp` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_nwp_frame(
    ctx: &WireContext<'_>,
    spec: &NwpSpec<'_>,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(v) = spec.version {
        body[0] = v;
    }
    if let Some(v) = spec.msgtype {
        body[1] = v;
    }
    if let Some(v) = spec.hidcount {
        body[2] = v;
    }
    if let Some(v) = spec.haddrlen {
        body[3] = v;
    }
    if let Some(hid) = spec.hid {
        let b = hid.as_bytes();
        let len = b.len().min(26);
        body[4..4 + len].copy_from_slice(&b[..len]);
    }
    if let Some(haddr) = &spec.haddr {
        let len = haddr.len().min(16);
        body[30..30 + len].copy_from_slice(&haddr[..len]);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0xC0DF,
        &body,
    ))
}
