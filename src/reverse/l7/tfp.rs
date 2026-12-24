//! Tinkerforge Protocol (TFP) (`tfp`) reverse decompiler.
//!
//! Standard: Tinkerforge Brick/Bricklet TCP/IP Protocol (TCP 4223).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u32, push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `tfp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tfp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let tfpuid = c_le_u32(payload, 0)?;
    let tfplen = *payload.get(4)?;
    if tfplen < 8 || usize::from(tfplen) > payload.len() {
        return None;
    }
    let fid = *payload.get(5)?;
    let byte6 = *payload.get(6)?;
    let byte7 = *payload.get(7)?;
    let tfpseq = (byte6 >> 4) & 0x0f;
    let authbit = (byte6 & 0x04) != 0;
    let oooptions = byte6 & 0x03;
    let errcode = (byte7 >> 6) & 0x03;
    let futureuse = byte7 & 0x3f;
    let end = usize::from(tfplen);
    let body = payload.get(8..end)?;

    let mut tokens = String::from("tfp");
    push_if(&mut tokens, "tfpuid", tfpuid, 0);
    push_if(&mut tokens, "fid", fid, 254);
    push_if(&mut tokens, "tfpseq", tfpseq, 1);
    push_flag_if(&mut tokens, "authbit", authbit);
    push_if(&mut tokens, "oooptions", oooptions, 0);
    push_if(&mut tokens, "errcode", errcode, 0);
    push_if(&mut tokens, "futureuse", futureuse, 0);
    push_bytes_if(&mut tokens, "bodyhex", body, &[]);

    Some(ProtocolDissection {
        protocol: Protocol::Tfp,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}
