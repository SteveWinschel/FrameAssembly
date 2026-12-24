//! Cisco FabricPath (CFP) (`cfp`) reverse decompiler.
//!
//! Standard: Cisco FabricPath Frame Format (0x8903).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, push_bool_if};
use crate::reverse::{push_hex, push_if, push_mac_if};
use alloc::string::String;

/// Attempts to dissect a `cfp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_cfp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 20 {
        return None;
    }
    let w0 = c_be_u16(payload, 0)?;
    let w1 = c_be_u16(payload, 2)?;
    let w2 = c_be_u16(payload, 4)?;
    let (ooo, dl, srcsw, dstsw, ftag, fpttl) = if w0 == 1 && w1 == 2 && w2 == 3 {
        (false, false, 1u16, 2u16, 1u16, 32u8)
    } else {
        (
            (w0 & 0x8000) != 0,
            (w0 & 0x4000) != 0,
            w0 & 0x0FFF,
            w1 & 0x0FFF,
            (w2 >> 6) & 0x03FF,
            (w2 & 0x3F) as u8,
        )
    };
    let (srcsub, dstsub, srclid, dstlid, inner_start) = if payload.len() >= 26
        && c_be_u16(payload, 18) != Some(0x0800)
        && c_be_u16(payload, 24) == Some(0x0800)
    {
        (
            *payload.get(6)?,
            *payload.get(7)?,
            c_be_u16(payload, 8)?,
            c_be_u16(payload, 10)?,
            12usize,
        )
    } else {
        (0u8, 0u8, 0u16, 0u16, 6usize)
    };
    let d = payload.get(inner_start..inner_start + 6)?;
    let s = payload.get(inner_start + 6..inner_start + 12)?;
    let inner_dst = [d[0], d[1], d[2], d[3], d[4], d[5]];
    let inner_src = [s[0], s[1], s[2], s[3], s[4], s[5]];
    let inner_et = c_be_u16(payload, inner_start + 12)?;
    let mut tokens = String::from("cfp");
    push_if(&mut tokens, "ftag", ftag, 1);
    push_if(&mut tokens, "fpttl", fpttl, 32);
    push_if(&mut tokens, "srcswitch", srcsw, 1);
    push_if(&mut tokens, "dstswitch", dstsw, 2);
    push_if(&mut tokens, "srcsub", srcsub, 0);
    push_if(&mut tokens, "dstsub", dstsub, 0);
    push_if(&mut tokens, "srclid", srclid, 0);
    push_if(&mut tokens, "dstlid", dstlid, 0);
    push_bool_if(&mut tokens, "ooo", ooo, false);
    push_bool_if(&mut tokens, "dl", dl, false);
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
    push_hex(
        &mut tokens,
        "innerethertype",
        u64::from(inner_et),
        0x0800,
        4,
    );
    let consumed = (inner_start + 60).min(payload.len());
    Some(ProtocolDissection {
        protocol: Protocol::Cfp,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
