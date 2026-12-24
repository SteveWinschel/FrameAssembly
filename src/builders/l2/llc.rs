//! IEEE 802.2 LLC / SNAP Raw Fallback (`llc`) Layer 2 wire builder.
//!
//! Standard: IEEE 802.2 / ISO/IEC 8802-2 (802.3 length <= 1500 or EtherType 0x8870).

use alloc::vec::Vec;

use crate::ast::LlcSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `llc` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds an IEEE 802.3 length-framed 802.2 LLC/SNAP Ethernet frame from `spec` and `payload_bytes`.
pub fn build_llc_frame(
    ctx: &WireContext<'_>,
    spec: &LlcSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    if *spec == LlcSpec::default() && payload_bytes.is_empty() {
        return Ok(crate::packet::build_ethernet_and_l2(
            ctx.src_mac,
            ctx.dst_mac,
            ctx.l2,
            0x0014,
            DEFAULT_BODY,
        ));
    }
    let dsap = spec.dsap.unwrap_or(0x00);
    let ssap = spec.ssap.unwrap_or(0x00);
    let ctrl = spec.ctrl.unwrap_or(0x03);
    let mut body = Vec::with_capacity(8 + payload_bytes.len());
    body.push(dsap);
    body.push(ssap);
    body.push(ctrl);
    if (dsap == 0xAA && ssap == 0xAA) || spec.oui.is_some() || spec.pid.is_some() {
        if let Some(oui) = &spec.oui
            && oui.len() == 3
        {
            body.extend_from_slice(oui);
        } else {
            body.extend_from_slice(&[0x00, 0x00, 0x00]);
        }
        let pid = spec.pid.unwrap_or(0x88B5);
        body.extend_from_slice(&pid.to_be_bytes());
    }
    body.extend_from_slice(payload_bytes);
    let len_field = u16::try_from(body.len()).unwrap_or(1500).min(1500);
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        len_field,
        &body,
    ))
}
