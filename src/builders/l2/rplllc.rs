//! IBM Remote Program Load over LLC (SAP 0xFC) (`rplllc`) Layer 2 wire builder.
//!
//! Standard: IBM RPL (DSAP/SSAP 0xFC).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::RplllcSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `rplllc` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0xFC, 0xFC, 0x03, 0x00, 0x11, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `rplllc` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_rplllc_frame(
    ctx: &WireContext<'_>,
    spec: &RplllcSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    if *spec == RplllcSpec::default() {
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
    let rpldata = spec.rpldata.as_deref().unwrap_or(&DEFAULT_BODY[7..20]);
    let llc_len = 7usize.saturating_add(rpldata.len());
    if llc_len > 1500 {
        return Err(CompilerError::BackendError(String::from(
            "rplllc length exceeds IEEE 802.3 maximum of 1500",
        )));
    }
    let len_u16 = u16::try_from(llc_len)
        .map_err(|_| CompilerError::BackendError(String::from("rplllc length overflow")))?;
    let mut body = Vec::with_capacity(llc_len.max(DEFAULT_BODY.len()) + payload_bytes.len());
    body.extend_from_slice(&[0xFC, 0xFC, 0x03]);
    body.extend_from_slice(&spec.rpllen.unwrap_or(17).to_be_bytes());
    body.extend_from_slice(&spec.rplcmd.unwrap_or(1).to_be_bytes());
    body.extend_from_slice(rpldata);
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
