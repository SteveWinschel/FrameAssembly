//! Distributed Checksum Clearinghouse (DCC) (`dcc`) reverse decompiler.
//!
//! Standard: Rhyolite Software DCC Client-Server UDP Protocol (UDP 6277).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Attempts to dissect a `dcc` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dcc(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 44 {
        return None;
    }
    let dcclen = c_be_u16(payload, 0)?;
    let dccver = c_be_u16(payload, 2)?;
    let dccop = *payload.get(4)?;
    if dccver == 0 || dccver > 6 || dccop > 25 {
        return None;
    }
    let dcctag = *payload.get(5)?;
    let dccflags = *payload.get(6)?;
    let mask = *payload.get(7)?;
    let clientid = c_be_u32(payload, 8)?;
    let dccseq = c_be_u32(payload, 12)?;

    let total_usize = usize::from(dcclen);
    let (ext, residual, len_override) = if total_usize >= 44 && total_usize <= payload.len() {
        (
            payload.get(44..total_usize)?,
            payload.get(total_usize..)?,
            false,
        )
    } else {
        (payload.get(44..)?, &[][..], true)
    };

    let mut tokens = String::from("dcc");
    push_if(&mut tokens, "dccver", dccver, 1);
    push_if(&mut tokens, "dccop", dccop, 1);
    push_if(&mut tokens, "dcctag", dcctag, 0);
    push_if(&mut tokens, "dccflags", dccflags, 0);
    push_if(&mut tokens, "clientid", clientid, 0);
    push_if(&mut tokens, "dccseq", dccseq, 0);
    if (mask & 0x01) != 0 {
        push_if(&mut tokens, "targetcnt", c_be_u32(payload, 16)?, 1);
    }
    if (mask & 0x02) != 0 {
        push_bytes_if(&mut tokens, "bodyck", payload.get(20..36)?, &[]);
    }

    let mut pos = 0usize;
    if (mask & 0x04) != 0 {
        let end = pos.checked_add(16)?;
        push_bytes_if(&mut tokens, "fuz1ck", ext.get(pos..end)?, &[]);
        pos = end;
    }
    if (mask & 0x08) != 0 {
        let end = pos.checked_add(16)?;
        push_bytes_if(&mut tokens, "fuz2ck", ext.get(pos..end)?, &[]);
        pos = end;
    }
    if (mask & 0x10) != 0 {
        let blen = usize::from(c_be_u16(ext, pos)?);
        let b_start = pos.checked_add(2)?;
        let b_end = b_start.checked_add(blen)?;
        let brand = core::str::from_utf8(ext.get(b_start..b_end)?).ok()?;
        push_str_if(&mut tokens, "brand", brand, "");
    }
    if len_override {
        push_if(&mut tokens, "dcclen", dcclen, (44 + ext.len()) as u16);
    }

    Some(ProtocolDissection {
        protocol: Protocol::Dcc,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
