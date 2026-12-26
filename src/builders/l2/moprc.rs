//! DEC MOP Remote Console Service (0x6002) (`moprc`) Layer 2 wire builder.
//!
//! Standard: DEC Maintenance Operations Protocol v4 (EtherType 0x6002).

use alloc::vec::Vec;

use crate::ast::MoprcSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `moprc` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x02, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `moprc` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_moprc_frame(
    ctx: &WireContext<'_>,
    spec: &MoprcSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let data = spec.mopdata.as_deref().unwrap_or(&[]);
    let moplen = spec
        .moplen
        .unwrap_or_else(|| u16::try_from(2usize.saturating_add(data.len())).unwrap_or(u16::MAX));
    let mopfunc = spec.mopfunc.unwrap_or(5);
    let mopres = spec.mopres.unwrap_or(0);
    let mut body = Vec::with_capacity(DEFAULT_BODY.len().max(4 + data.len()) + payload_bytes.len());
    body.extend_from_slice(&moplen.to_le_bytes());
    body.push(mopfunc);
    body.push(mopres);
    body.extend_from_slice(data);
    if body.len() < DEFAULT_BODY.len() {
        body.resize(DEFAULT_BODY.len(), 0);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x6002,
        &body,
    ))
}
