//! HomePlug AV / IEEE 1901 Powerline MME (`homeplugav`) Layer 2 wire builder.
//!
//! Standard: HomePlug AV 1.1 / IEEE 1901-2010.

use crate::ast::HomeplugavSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `homeplugav` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_homeplugav_frame(
    ctx: &WireContext<'_>,
    spec: &HomeplugavSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mmv = spec.mmv.unwrap_or(1);
    let mut mmtype = spec.mmtype.unwrap_or(0xA000);
    if spec.swver == Some(true) {
        mmtype = 0xA000;
    }
    if spec.nwinfo == Some(true) {
        mmtype = 0x6038;
    }
    if let Some(cat) = spec.category {
        mmtype = (mmtype & 0x1FFF) | (u16::from(cat & 0x03) << 13);
    }
    if let Some(dir) = spec.msgdir {
        mmtype = (mmtype & 0xFFFC) | u16::from(dir & 0x03);
    }
    let nfmi = spec.nfmi.unwrap_or(0) & 0x0F;
    let fnmi = spec.fnmi.unwrap_or(0) & 0x0F;
    let fmi = spec.fmi.unwrap_or(u16::from((nfmi << 4) | fnmi));
    let fmsn = spec.fmsn.unwrap_or(0);
    let devcap = spec.devcap.unwrap_or(0);
    let mut body = Vec::with_capacity(46 + payload_bytes.len());
    body.push(mmv);
    body.extend_from_slice(&mmtype.to_le_bytes());
    if fmi != 0 {
        body.push((fmi & 0xFF) as u8);
        body.push(((fmi >> 8) & 0xFF) as u8);
    } else if fmsn != 0 {
        body.push(0);
        body.push(fmsn);
    } else {
        body.extend_from_slice(&[0, 0]);
    }
    if let Some(oui) = spec.oui.as_deref() {
        for i in 0..3 {
            body.push(oui.get(i).copied().unwrap_or(0));
        }
    } else {
        body.extend_from_slice(&[0x00, 0xB0, 0x52]);
    }
    body.push(devcap);
    body.resize(46, 0);
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x88E1,
        &body,
    ))
}
