//! Novell Distributed Print System (NDPS) (`ndps`) reverse decompiler.
//!
//! Standard: Novell Distributed Print System / ONC RPC (TCP 3014, 3016-3019, 3369).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `ndps` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ndps(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 28 {
        return None;
    }
    let rm = c_be_u32(payload, 0)?;
    let lastfrag = (rm & 0x8000_0000) != 0;
    let rec_len = usize::try_from(rm & 0x7FFF_FFFF).ok()?;
    if rec_len < 24 {
        return None;
    }
    let end = 4usize.checked_add(rec_len)?;
    let inner = payload.get(4..end)?;

    let xid = c_be_u32(inner, 0)?;
    let msgtype = c_be_u32(inner, 4)?;
    let rpcver = c_be_u32(inner, 8)?;
    let program = c_be_u32(inner, 12)?;
    let progver = c_be_u32(inner, 16)?;
    let proc = c_be_u32(inner, 20)?;

    let mut tokens = String::from("ndps");
    push_if(&mut tokens, "xid", xid, 1);
    push_if(&mut tokens, "msgtype", msgtype, 0);
    push_if(&mut tokens, "rpcver", rpcver, 2);
    push_if(&mut tokens, "program", program, 100_000);
    push_if(&mut tokens, "progver", progver, 1);
    push_if(&mut tokens, "proc", proc, 0);
    push_bool_if(&mut tokens, "lastfrag", lastfrag, true);

    if inner.len() >= 40 {
        let credflavor = c_be_u32(inner, 24)?;
        let verfflavor = c_be_u32(inner, 32)?;
        let bodyhex = inner.get(40..)?;
        push_if(&mut tokens, "credflavor", credflavor, 0);
        push_if(&mut tokens, "verfflavor", verfflavor, 0);
        push_bytes_if(&mut tokens, "bodyhex", bodyhex, &[]);
    }

    Some(ProtocolDissection {
        protocol: Protocol::Ndps,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}
