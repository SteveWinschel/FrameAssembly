//! Apple Filing Protocol (AFP over DSI) (`afp`) reverse decompiler.
//!
//! Standard: Apple Filing Protocol Specification v3.4 (over DSI TCP 548).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `afp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_afp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 18 {
        return None;
    }
    let dsiflags = *payload.first()?;
    let dsicmd = *payload.get(1)?;
    if dsiflags > 1 || !matches!(dsicmd, 2 | 6) {
        return None;
    }
    let reqid = c_be_u16(payload, 2)?;
    let erroff = c_be_u32(payload, 4)?;
    let totallen = usize::try_from(c_be_u32(payload, 8)?).ok()?;
    if totallen < 2 {
        return None;
    }
    let end = 16usize.checked_add(totallen)?;
    let afp = payload.get(16..end)?;
    let afpcmd = *afp.first()?;
    let afppad = *afp.get(1)?;

    let mut tokens = String::from("afp");
    push_if(&mut tokens, "afpcmd", afpcmd, 16);
    push_if(&mut tokens, "afppad", afppad, 0);
    push_if(&mut tokens, "dsiflags", dsiflags, 0);
    push_if(&mut tokens, "dsicmd", dsicmd, 2);
    push_if(&mut tokens, "reqid", reqid, 1);
    push_if(&mut tokens, "erroff", erroff, 0);

    let rest = if afp.len() >= 12 {
        let bitmap = c_be_u16(afp, 2)?;
        let volid = c_be_u16(afp, 4)?;
        let did = c_be_u32(afp, 6)?;
        let fork = c_be_u16(afp, 10)?;
        push_if(&mut tokens, "bitmap", bitmap, 0);
        push_if(&mut tokens, "volid", volid, 0);
        push_if(&mut tokens, "did", did, 0);
        push_if(&mut tokens, "fork", fork, 0);
        afp.get(12..)?
    } else {
        afp.get(2..)?
    };
    push_bytes_if(&mut tokens, "bodyhex", rest, &[]);

    Some(ProtocolDissection {
        protocol: Protocol::Afp,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}
