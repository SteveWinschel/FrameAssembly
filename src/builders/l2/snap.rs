//! IEEE 802.2 SNAP Frame (RFC 1042) (`snap`) Layer 2 wire builder.
//!
//! Standard: IEEE 802.2 SNAP / RFC 1042 (DSAP/SSAP=0xAA, Ctrl=0x03).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::SnapSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `snap` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00, 0x45, 0x00, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00,
    0x40, 0x3B, 0x66, 0xAC, 0x0A, 0x00, 0x00, 0x01, 0x0A, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `snap` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_snap_frame(
    ctx: &WireContext<'_>,
    spec: &SnapSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    if *spec == SnapSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        if !payload_bytes.is_empty() {
            body.extend_from_slice(payload_bytes);
        }
        return Ok(crate::packet::build_ethernet_and_l2(
            ctx.src_mac,
            ctx.dst_mac,
            ctx.l2,
            0x001C,
            &body,
        ));
    }
    let oui = spec.oui.as_deref().unwrap_or(&[0x00, 0x00, 0x00]);
    if oui.len() != 3 {
        return Err(CompilerError::BackendError(String::from(
            "snap oui must be exactly 3 bytes",
        )));
    }
    let snapdata = spec.snapdata.as_deref().unwrap_or(&DEFAULT_BODY[8..28]);
    let llc_len = 8usize.saturating_add(snapdata.len());
    if llc_len > 1500 {
        return Err(CompilerError::BackendError(String::from(
            "snap length exceeds IEEE 802.3 maximum of 1500",
        )));
    }
    let len_u16 = u16::try_from(llc_len)
        .map_err(|_| CompilerError::BackendError(String::from("snap length overflow")))?;
    let mut body = Vec::with_capacity(llc_len.max(DEFAULT_BODY.len()) + payload_bytes.len());
    body.extend_from_slice(&[0xAA, 0xAA, 0x03]);
    body.extend_from_slice(oui);
    body.extend_from_slice(&spec.pid.unwrap_or(0x0800).to_be_bytes());
    body.extend_from_slice(snapdata);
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
