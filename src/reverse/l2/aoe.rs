//! ATA over Ethernet (AoE) (`aoe`) reverse decompiler.
//!
//! Standard: Coraid AoE Specification Rev 11.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bool_if};
use crate::reverse::push_if;
use alloc::string::String;

/// Attempts to dissect a `aoe` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_aoe(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 18 {
        return None;
    }
    let b0 = *payload.first()?;
    let ver = (b0 >> 4) & 0x0F;
    let resp = (b0 & 0x08) != 0;
    let errf = (b0 & 0x04) != 0;
    let errcode = *payload.get(1)?;
    let major = c_be_u16(payload, 2)?;
    let minor = *payload.get(4)?;
    let cmd = *payload.get(5)?;
    let tag = c_be_u32(payload, 6)?;
    let mut tokens = String::from("aoe");
    push_if(&mut tokens, "version", ver, 1);
    push_bool_if(&mut tokens, "response", resp, false);
    push_bool_if(&mut tokens, "errorflag", errf, false);
    push_if(&mut tokens, "errcode", errcode, 0);
    push_if(&mut tokens, "major", major, 1);
    push_if(&mut tokens, "minor", minor, 2);
    push_if(&mut tokens, "cmd", cmd, 1);
    push_if(&mut tokens, "tag", tag, 1);
    let consumed = if cmd == 0 && payload.len() >= 22 {
        let aflags = *payload.get(10)?;
        let scnt = *payload.get(12)?;
        let lba_s = payload.get(14..20)?;
        let mut lba_b = [0u8; 8];
        lba_b[..6].copy_from_slice(lba_s);
        let lba = u64::from_le_bytes(lba_b);
        push_if(&mut tokens, "aflags", aflags, 0);
        push_if(&mut tokens, "scnt", scnt, 16);
        push_if(&mut tokens, "lba", lba, 0);
        22usize
    } else {
        let bufcnt = c_be_u16(payload, 10)?;
        let firmware = c_be_u16(payload, 12)?;
        let scnt = *payload.get(14)?;
        let vc = *payload.get(15)?;
        let aoever = (vc >> 4) & 0x0F;
        let ccmd = vc & 0x0F;
        push_if(&mut tokens, "bufcnt", bufcnt, 16);
        push_if(&mut tokens, "firmware", firmware, 256);
        push_if(&mut tokens, "scnt", scnt, 16);
        push_if(&mut tokens, "aoever", aoever, 1);
        push_if(&mut tokens, "ccmd", ccmd, 0);
        18usize
    };
    Some(ProtocolDissection {
        protocol: Protocol::Aoe,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
