//! Ethereum devp2p RLPx (`devp2p`) reverse decompiler.
//!
//! Standard: Ethereum devp2p RLPx Spec (<https://github.com/ethereum/devp2p/blob/master/rlpx.md>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `devp2p` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_devp2p(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let authsize = usize::from(c_be_u16(payload, 0)?);
    if authsize < 2 {
        return None;
    }
    let mut end = 2usize.checked_add(authsize)?;
    let authdata = payload.get(2..end)?;

    let mut t = String::from("devp2p");
    push_bytes_if(
        &mut t,
        "authdata",
        authdata,
        crate::builders::l7::devp2p::DEFAULT_AUTHDATA,
    );

    if payload.get(end..end.checked_add(4)?) == Some(b"RLPX")
        && let (Some(&rlpver), Some(listenport), Some(&clen)) = (
            payload.get(end.checked_add(4)?),
            c_be_u16(payload, end.checked_add(5)?),
            payload.get(end.checked_add(7)?),
        )
    {
        let cstart = end.checked_add(8)?;
        let cend = cstart.checked_add(usize::from(clen))?;
        if let Some(client_b) = payload.get(cstart..cend)
            && let Ok(clientid) = core::str::from_utf8(client_b)
        {
            push_if(&mut t, "rlpver", rlpver, 5);
            push_str_if(&mut t, "clientid", clientid, "");
            push_if(&mut t, "listenport", listenport, 30303);
            end = cend;
        }
    }

    Some(sd(
        Protocol::Devp2p,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
