//! Banyan VINES over IEEE 802.2 LLC (SAP 0xBC) (`vinesllc`) Layer 2 wire builder.
//!
//! Standard: Banyan VINES LLC (DSAP/SSAP 0xBC).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::VinesllcSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `vinesllc` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0xBC, 0xBC, 0x03, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `vinesllc` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_vinesllc_frame(
    ctx: &WireContext<'_>,
    spec: &VinesllcSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    if *spec == VinesllcSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        if !payload_bytes.is_empty() {
            body.extend_from_slice(payload_bytes);
        }
        return Ok(crate::packet::build_ethernet_and_l2(
            ctx.src_mac,
            ctx.dst_mac,
            ctx.l2,
            0x001E,
            &body,
        ));
    }
    let vdata = spec.vdata.as_deref().unwrap_or(&DEFAULT_BODY[4..30]);
    let llc_len = 4usize.saturating_add(vdata.len());
    if llc_len > 1500 {
        return Err(CompilerError::BackendError(String::from(
            "vinesllc length exceeds IEEE 802.3 maximum of 1500",
        )));
    }
    let len_u16 = u16::try_from(llc_len)
        .map_err(|_| CompilerError::BackendError(String::from("vinesllc length overflow")))?;
    let mut body = Vec::with_capacity(llc_len.max(DEFAULT_BODY.len()) + payload_bytes.len());
    body.extend_from_slice(&[0xBC, 0xBC, 0x03, spec.vproto.unwrap_or(2)]);
    body.extend_from_slice(vdata);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    } else if body.len() < DEFAULT_BODY.len() {
        body.resize(DEFAULT_BODY.len(), 0);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        len_u16,
        &body,
    ))
}
