//! Realtek Loop Detection Protocol (RLDP) (`rldp`) reverse decompiler.
//!
//! Standard: Realtek Layer 2 Protocol (0x8899 proto 0x03).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{push_hex, push_if, push_mac_if};
use alloc::string::String;

/// Attempts to dissect a `rldp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rldp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 18 || payload.first() != Some(&0x03) {
        return None;
    }
    let opcode = *payload.get(1)?;
    let authkey = c_be_u16(payload, 2)?;
    let loopid = c_be_u16(payload, 4)?;
    let srcportnum = *payload.get(6)?;
    let dstportnum = *payload.get(7)?;
    let dm = payload.get(8..14)?;
    let devmac = [dm[0], dm[1], dm[2], dm[3], dm[4], dm[5]];
    let vlanid = c_be_u16(payload, 14)? & 0x0FFF;
    let interval = c_be_u16(payload, 16)?;
    let mut tokens = String::from("rldp");
    push_if(&mut tokens, "opcode", opcode, 0);
    push_hex(&mut tokens, "authkey", u64::from(authkey), 0x2379, 4);
    push_if(&mut tokens, "loopid", loopid, 0);
    push_if(&mut tokens, "srcportnum", srcportnum, 0);
    push_if(&mut tokens, "dstportnum", dstportnum, 0);
    push_mac_if(&mut tokens, "devmac", devmac, [0; 6]);
    push_if(&mut tokens, "vlanid", vlanid, 0);
    push_if(&mut tokens, "interval", interval, 0);
    if payload.len() < 46 {
        push_if(
            &mut tokens,
            "padlen",
            payload.len().saturating_sub(4) as u8,
            42,
        );
    }
    let consumed = 46usize.min(payload.len());
    Some(ProtocolDissection {
        protocol: Protocol::Rldp,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
