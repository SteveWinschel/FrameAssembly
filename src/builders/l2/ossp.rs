//! IEEE 802.3 Organization Specific Slow Protocol (OSSP) (`ossp`) Layer 2 wire builder.
//!
//! Standard: IEEE 802.3 Annex 57A (`EtherType = 0x8809`, subtype `0x0A`).

use crate::ast::OsspSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Default zero-modifier `ossp` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x0a, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds an `ossp` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_ossp_frame(
    ctx: &WireContext<'_>,
    spec: &OsspSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    if *spec == OsspSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return Ok(crate::packet::build_ethernet_and_l2(
            ctx.src_mac,
            ctx.dst_mac,
            ctx.l2,
            0x8809,
            &body,
        ));
    }

    let subtype = spec.subtype.unwrap_or(10);
    let mut oui = [0u8; 3];
    if let Some(src_oui) = spec.oui.as_deref() {
        for (i, b) in src_oui.iter().take(3).enumerate() {
            oui[i] = *b;
        }
    }
    let ossubtype = spec.ossubtype.unwrap_or(0);
    let version = spec.version.unwrap_or(1) & 0x0F;
    let eventflag = u8::from(spec.eventflag.unwrap_or(false));
    let esmcflag = u8::from(spec.esmcflag.unwrap_or(false));
    let ql = spec.ql.unwrap_or(0) & 0x0F;
    let tlvdata = spec.tlvdata.as_deref().unwrap_or(&[]);
    let data = spec.data.as_deref().unwrap_or(&[]);
    let padlen = usize::from(spec.padlen.unwrap_or(41).min(46));

    let mut body = Vec::with_capacity(46 + tlvdata.len() + payload_bytes.len());
    body.push(subtype);
    body.extend_from_slice(&oui);
    // Byte 4 preserves DEFAULT_BODY's 0x0c when ossubtype==0; otherwise encodes ossubtype.
    body.push(if ossubtype == 0 { 0x0c } else { ossubtype });
    body.push((version << 4) | (eventflag << 3) | (esmcflag << 2));
    body.push(ql);
    let mut inner_len = 0usize;
    if !tlvdata.is_empty() {
        body.push(tlvdata.len().min(usize::from(u8::MAX)) as u8);
        body.extend_from_slice(tlvdata);
        inner_len = 1 + tlvdata.len();
    } else if !data.is_empty() {
        body.push(0);
        body.extend_from_slice(data);
        inner_len = 1 + data.len();
    }
    let min_len = 5usize
        .saturating_add(padlen)
        .max(7usize.saturating_add(inner_len));
    if body.len() < min_len {
        body.resize(min_len, 0);
    }
    body.extend_from_slice(payload_bytes);

    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x8809,
        &body,
    ))
}
