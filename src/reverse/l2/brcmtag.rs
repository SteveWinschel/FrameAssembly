//! Broadcom Switch Tag Protocol (BRCM-Tag) (`brcmtag`) reverse decompiler.
//!
//! Standard: Linux net/dsa/tag_brcm.c / Broadcom StrataXGS/Robo.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::push_bool_if;
use crate::reverse::{push_hex, push_if};
use alloc::string::String;

/// Attempts to dissect a `brcmtag` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_brcmtag(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let b0 = *payload.first()?;
    let b1 = *payload.get(1)?;
    let b2 = *payload.get(2)?;
    let b3 = *payload.get(3)?;
    let opcode = (b0 >> 5) & 0x07;
    let tcval = (b0 >> 2) & 0x07;
    let te = b0 & 0x03;
    let ts = (b1 & 0x80) != 0;
    let mut tokens = String::from("brcmtag");
    push_if(&mut tokens, "opcode", opcode, 0);
    push_if(&mut tokens, "tcval", tcval, 0);
    push_if(&mut tokens, "te", te, 0);
    push_bool_if(&mut tokens, "ts", ts, false);
    if (b1 & 0x40) != 0 {
        push_bool_if(&mut tokens, "mirror", true, false);
        push_if(&mut tokens, "srcportid", b1 & 0x1F, 0);
        push_if(&mut tokens, "reason", b2, 0);
        push_if(&mut tokens, "dstportmap", u16::from(b3), 0);
    } else {
        let dstportmap = (u16::from(b1 & 0x7F) << 8) | u16::from(b2);
        let srcportid = b3 & 0x1F;
        push_if(&mut tokens, "dstportmap", dstportmap, 0);
        push_if(&mut tokens, "srcportid", srcportid, 0);
    }
    let padbyte = payload.get(4).copied().unwrap_or(0xAA);
    push_hex(&mut tokens, "padbyte", u64::from(padbyte), 0xAA, 2);
    if payload.len() < 46 {
        push_if(
            &mut tokens,
            "paylen",
            payload.len().saturating_sub(4) as u16,
            42,
        );
    }
    let consumed = 46usize.min(payload.len());
    Some(ProtocolDissection {
        protocol: Protocol::Brcmtag,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
