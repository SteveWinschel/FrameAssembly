//! Wake-on-LAN Magic Packet (WoL) (`wol`) reverse decompiler.
//!
//! Standard: AMD Magic Packet Technology White Paper (0x0842).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::push_bytes_if;
use crate::reverse::{push_if, push_mac_if};
use alloc::string::String;

/// Attempts to dissect a `wol` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_wol(payload: &[u8]) -> Option<ProtocolDissection> {
    let sync_count = payload.iter().take_while(|&&b| b == 0xFF).count();
    if sync_count < 6 || payload.len() < sync_count + 6 {
        return None;
    }
    let m = payload.get(sync_count..sync_count + 6)?;
    let targetmac = [m[0], m[1], m[2], m[3], m[4], m[5]];
    let mut reps = 1usize;
    while reps < 32 {
        let start = sync_count + reps * 6;
        if payload.get(start..start + 6) == Some(m) {
            reps += 1;
        } else {
            break;
        }
    }
    let after = sync_count + reps * 6;
    if reps < 16 && payload.len() != after {
        return None;
    }
    let rem = payload.get(after..).unwrap_or(&[]);
    let mut tokens = String::from("wol");
    push_mac_if(
        &mut tokens,
        "targetmac",
        targetmac,
        [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
    );
    push_if(&mut tokens, "syncbytes", sync_count as u8, 6);
    push_if(&mut tokens, "repetitions", reps as u8, 16);
    let mut consumed = after;
    if rem.len() == 4 || rem.len() == 6 {
        if rem.len() == 6 && rem.iter().all(|&b| b == 0) {
            push_if(&mut tokens, "secureon", 1u8, 0);
        } else if rem.iter().any(|&b| b != 0) {
            push_bytes_if(&mut tokens, "password", rem, &[]);
        } else {
            push_if(&mut tokens, "padlen", rem.len() as u8, 0);
        }
        consumed = payload.len();
    } else if !rem.is_empty() && rem.iter().all(|&b| b == 0) && rem.len() <= 64 {
        push_if(&mut tokens, "padlen", rem.len() as u8, 0);
        consumed = payload.len();
    }
    Some(ProtocolDissection {
        protocol: Protocol::Wol,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
