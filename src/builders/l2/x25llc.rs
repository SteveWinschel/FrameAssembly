//! X.25 over IEEE 802.2 LLC (SAP 0x7E) (`x25llc`) Layer 2 wire builder.
//!
//! Standard: ISO 8208 / X.25 over LLC (DSAP/SSAP 0x7E).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::X25llcSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `x25llc` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x7E, 0x7E, 0x03, 0x10, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `x25llc` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_x25llc_frame(
    ctx: &WireContext<'_>,
    spec: &X25llcSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    if *spec == X25llcSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        if !payload_bytes.is_empty() {
            body.extend_from_slice(payload_bytes);
        }
        return Ok(crate::packet::build_ethernet_and_l2(
            ctx.src_mac,
            ctx.dst_mac,
            ctx.l2,
            0x0014,
            &body,
        ));
    }
    let gfi = spec.gfi.unwrap_or(1);
    let lcn = spec.lcn.unwrap_or(1);
    if gfi > 15 || lcn > 0x0FFF {
        return Err(CompilerError::BackendError(String::from(
            "x25llc gfi or lcn out of range",
        )));
    }
    let x25data = spec.x25data.as_deref().unwrap_or(&DEFAULT_BODY[6..20]);
    let llc_len = 6usize.saturating_add(x25data.len());
    if llc_len > 1500 {
        return Err(CompilerError::BackendError(String::from(
            "x25llc length exceeds IEEE 802.3 maximum of 1500",
        )));
    }
    let len_u16 = u16::try_from(llc_len)
        .map_err(|_| CompilerError::BackendError(String::from("x25llc length overflow")))?;
    let gfi_lcn = (u16::from(gfi) << 12) | lcn;
    let mut body = Vec::with_capacity(llc_len.max(DEFAULT_BODY.len()) + payload_bytes.len());
    body.extend_from_slice(&[0x7E, 0x7E, 0x03]);
    body.extend_from_slice(&gfi_lcn.to_be_bytes());
    body.push(spec.pkttype.unwrap_or(0));
    body.extend_from_slice(x25data);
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
