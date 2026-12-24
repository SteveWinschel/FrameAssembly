//! IEEE 802.1ah Provider Backbone Bridges (PBB I-TAG) (`pbb`) reverse decompiler.
//!
//! Standard: IEEE 802.1ah-2008 / IEEE 802.1Q.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, push_bool_if};
use crate::reverse::{push_hex, push_if, push_mac_if};
use alloc::string::String;

/// Attempts to dissect a `pbb` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pbb(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 18 {
        return None;
    }
    let tci0 = *payload.first()?;
    let ipcp = (tci0 >> 5) & 0x07;
    let idei = (tci0 & 0x10) != 0;
    let uca = (tci0 & 0x08) != 0;
    let res1 = (tci0 & 0x04) != 0;
    let res2 = tci0 & 0x03;
    let isid = (u32::from(*payload.get(1)?) << 16)
        | (u32::from(*payload.get(2)?) << 8)
        | u32::from(*payload.get(3)?);
    let dmac_s = payload.get(4..10)?;
    let inner_dst = [
        dmac_s[0], dmac_s[1], dmac_s[2], dmac_s[3], dmac_s[4], dmac_s[5],
    ];
    let smac_s = payload.get(10..16)?;
    let inner_src = [
        smac_s[0], smac_s[1], smac_s[2], smac_s[3], smac_s[4], smac_s[5],
    ];
    let mut pos = 16usize;
    let mut ethertype = c_be_u16(payload, pos)?;
    pos += 2;
    let mut cvlan = 0u16;
    if ethertype == 0x8100 && payload.len() >= pos + 4 {
        cvlan = c_be_u16(payload, pos)? & 0x0FFF;
        ethertype = c_be_u16(payload, pos + 2)?;
        pos += 4;
    }
    let mut tokens = String::from("pbb");
    push_if(&mut tokens, "ipcp", ipcp, 0);
    push_bool_if(&mut tokens, "idei", idei, false);
    push_bool_if(&mut tokens, "uca", uca, false);
    push_bool_if(&mut tokens, "res1", res1, false);
    push_if(&mut tokens, "res2", res2, 0);
    push_if(&mut tokens, "isid", isid, 100);
    push_mac_if(
        &mut tokens,
        "innersrcmac",
        inner_src,
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
    );
    push_mac_if(
        &mut tokens,
        "innerdstmac",
        inner_dst,
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
    );
    push_if(&mut tokens, "cvlan", cvlan, 0);
    push_hex(
        &mut tokens,
        "innerethertype",
        u64::from(ethertype),
        0x0800,
        4,
    );
    let mut consumed = pos;
    let def_inner = &crate::builders::l2::pbb::DEFAULT_BODY[18..50];
    if let Some(end) = pos.checked_add(def_inner.len())
        && payload.get(pos..end) == Some(def_inner)
    {
        consumed = end.max(64).min(payload.len());
    }
    Some(ProtocolDissection {
        protocol: Protocol::Pbb,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
