//! IETF TRILL (Transparent Interconnection of Lots of Links) (`trill`) reverse decompiler.
//!
//! Standard: RFC 6325.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, push_bool_if};
use crate::reverse::{push_hex, push_if, push_mac_if};
use alloc::string::String;

/// Attempts to dissect a `trill` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_trill(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 20 {
        return None;
    }
    let w0 = c_be_u16(payload, 0)?;
    let ver = ((w0 >> 14) & 0x03) as u8;
    let res = ((w0 >> 12) & 0x03) as u8;
    let mbit = ((w0 >> 11) & 0x01) != 0;
    let optlen = ((w0 >> 6) & 0x1F) as u8;
    let hop = (w0 & 0x3F) as u8;
    let egress = c_be_u16(payload, 2)?;
    let ingress = c_be_u16(payload, 4)?;
    let opt_bytes = usize::from(optlen).checked_mul(4)?;
    let mut chb = false;
    let mut ce2e = false;
    if optlen > 0 {
        let b0 = *payload.get(6)?;
        chb = (b0 & 0x80) != 0;
        ce2e = (b0 & 0x40) != 0;
    }
    let inner_start = 6usize.checked_add(opt_bytes)?;
    let dmac_s = payload.get(inner_start..inner_start.checked_add(6)?)?;
    let inner_dst = [
        dmac_s[0], dmac_s[1], dmac_s[2], dmac_s[3], dmac_s[4], dmac_s[5],
    ];
    let smac_s = payload.get(inner_start + 6..inner_start + 12)?;
    let inner_src = [
        smac_s[0], smac_s[1], smac_s[2], smac_s[3], smac_s[4], smac_s[5],
    ];
    let mut pos = inner_start + 12;
    let mut inner_et = c_be_u16(payload, pos)?;
    pos += 2;
    let mut cvlan = 0u16;
    if inner_et == 0x8100 && payload.len() >= pos + 4 {
        cvlan = c_be_u16(payload, pos)? & 0x0FFF;
        inner_et = c_be_u16(payload, pos + 2)?;
        pos += 4;
    }
    let mut tokens = String::from("trill");
    push_if(&mut tokens, "version", ver, 0);
    push_if(&mut tokens, "reserved", res, 0);
    push_bool_if(&mut tokens, "multidest", mbit, false);
    push_if(&mut tokens, "optlen", optlen, 0);
    push_if(&mut tokens, "hopcount", hop, 32);
    push_if(&mut tokens, "egressnick", egress, 2);
    push_if(&mut tokens, "ingressnick", ingress, 1);
    push_bool_if(&mut tokens, "chb", chb, false);
    push_bool_if(&mut tokens, "ce2e", ce2e, false);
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
        u64::from(inner_et),
        0x0800,
        4,
    );
    let mut consumed = pos;
    let def_inner = &crate::builders::l2::trill::DEFAULT_BODY[20..52];
    if let Some(end) = pos.checked_add(def_inner.len())
        && payload.get(pos..end) == Some(def_inner)
    {
        consumed = (inner_start + 60).min(payload.len());
    }
    Some(ProtocolDissection {
        protocol: Protocol::Trill,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
