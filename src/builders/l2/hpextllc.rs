//! HP Extended LLC (SAP 0xF8) (`hpextllc`) Layer 2 wire builder.
//!
//! Standard: HP Extended LLC (DSAP/SSAP 0xF8).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::HpextllcSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `hpextllc` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0xF8, 0xF8, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `hpextllc` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_hpextllc_frame(
    ctx: &WireContext<'_>,
    spec: &HpextllcSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    if *spec == HpextllcSpec::default() {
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
    let hpdata = spec.hpdata.as_deref().unwrap_or(&DEFAULT_BODY[7..16]);
    let llc_len = 7usize.saturating_add(hpdata.len());
    if llc_len > 1500 {
        return Err(CompilerError::BackendError(String::from(
            "hpextllc length exceeds IEEE 802.3 maximum of 1500",
        )));
    }
    let len_u16 = u16::try_from(llc_len)
        .map_err(|_| CompilerError::BackendError(String::from("hpextllc length overflow")))?;
    let mut body = Vec::with_capacity(llc_len.max(DEFAULT_BODY.len()) + payload_bytes.len());
    body.extend_from_slice(&[0xF8, 0xF8, 0x03]);
    body.extend_from_slice(&spec.dxsap.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&spec.sxsap.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(hpdata);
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
