//! IEEE 802.1ah Provider Backbone Bridges (PBB I-TAG) (`pbb`) Layer 2 wire builder.
//!
//! Standard: IEEE 802.1ah-2008 / IEEE 802.1Q.

use crate::ast::PbbSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Default zero-modifier `pbb` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x64, 0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
    0x08, 0x00, 0x45, 0x00, 0x00, 0x20, 0x12, 0x34, 0x00, 0x00, 0x40, 0x11, 0x54, 0x97, 0x0a, 0x00,
    0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x04, 0xd2, 0x16, 0x2e, 0x00, 0x0c, 0x29, 0x3a, 0x54, 0x45,
    0x53, 0x54, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `pbb` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_pbb_frame(
    ctx: &WireContext<'_>,
    spec: &PbbSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let ipcp = spec.ipcp.unwrap_or(0) & 0x07;
    let idei = u8::from(spec.idei.unwrap_or(false));
    let uca = u8::from(spec.uca.unwrap_or(false));
    let res1 = u8::from(spec.res1.unwrap_or(false));
    let res2 = spec.res2.unwrap_or(0) & 0x03;
    let isid = spec.isid.unwrap_or(100) & 0x00FF_FFFF;
    let tci0 = (ipcp << 5) | (idei << 4) | (uca << 3) | (res1 << 2) | res2;
    let inner_dst = spec
        .innerdstmac
        .unwrap_or([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    let inner_src = spec
        .innersrcmac
        .unwrap_or([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    let inner_et = spec.innerethertype.unwrap_or(0x0800);
    let cvlan = spec.cvlan.unwrap_or(0);
    let mut body = Vec::with_capacity(64 + payload_bytes.len());
    body.push(tci0);
    body.push((isid >> 16) as u8);
    body.push((isid >> 8) as u8);
    body.push(isid as u8);
    body.extend_from_slice(&inner_dst);
    body.extend_from_slice(&inner_src);
    if cvlan != 0 {
        body.extend_from_slice(&0x8100u16.to_be_bytes());
        body.extend_from_slice(&(cvlan & 0x0FFF).to_be_bytes());
    }
    body.extend_from_slice(&inner_et.to_be_bytes());
    body.extend_from_slice(&DEFAULT_BODY[18..50]);
    let inner_len = body.len() - 4;
    if inner_len < 60 {
        body.resize(body.len() + (60 - inner_len), 0);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    let src_mac = spec.bsrcmac.unwrap_or(ctx.src_mac);
    let dst_mac = spec.bdstmac.unwrap_or(ctx.dst_mac);
    let bvid = spec.bvid.unwrap_or(0);
    if bvid != 0 {
        let mut frame = Vec::with_capacity(18 + body.len());
        frame.extend_from_slice(&dst_mac);
        frame.extend_from_slice(&src_mac);
        frame.extend_from_slice(&0x88A8u16.to_be_bytes());
        frame.extend_from_slice(&(bvid & 0x0FFF).to_be_bytes());
        frame.extend_from_slice(&0x88E7u16.to_be_bytes());
        frame.extend_from_slice(&body);
        return Ok(frame);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        src_mac, dst_mac, ctx.l2, 0x88E7, &body,
    ))
}
