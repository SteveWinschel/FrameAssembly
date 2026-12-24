//! IBM SNA over IEEE 802.2 LLC (SAP 0x04) (`snallc`) Layer 2 wire builder.
//!
//! Standard: IBM SNA / IEEE 802.2 (DSAP/SSAP 0x04).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::SnallcSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `snallc` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x04, 0x04, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `snallc` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_snallc_frame(
    ctx: &WireContext<'_>,
    spec: &SnallcSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    if *spec == SnallcSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        if !payload_bytes.is_empty() {
            body.extend_from_slice(payload_bytes);
        }
        return Ok(crate::packet::build_ethernet_and_l2(
            ctx.src_mac,
            ctx.dst_mac,
            ctx.l2,
            0x0010,
            &body,
        ));
    }
    let snadata = spec.snadata.as_deref().unwrap_or(&DEFAULT_BODY[3..16]);
    let llc_len = 3usize.saturating_add(snadata.len());
    if llc_len > 1500 {
        return Err(CompilerError::BackendError(String::from(
            "snallc length exceeds IEEE 802.3 maximum of 1500",
        )));
    }
    let len_u16 = u16::try_from(llc_len)
        .map_err(|_| CompilerError::BackendError(String::from("snallc length overflow")))?;
    let mut body = Vec::with_capacity(llc_len.max(DEFAULT_BODY.len()) + payload_bytes.len());
    body.push(spec.dsap.unwrap_or(0x04));
    body.push(spec.ssap.unwrap_or(0x04));
    body.push(spec.ctrl.unwrap_or(0x03));
    body.extend_from_slice(snadata);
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
