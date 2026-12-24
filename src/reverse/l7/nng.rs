//! NNG / nanomsg Scalability Protocols (SP) (`nng`) reverse decompiler.
//!
//! Standard: nanomsg SP TCP Transport RFC (<https://raw.githubusercontent.com/nanomsg/nanomsg/master/rfc/sp-tcp-mapping-01.txt>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u64, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `nng` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_nng(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 || payload.get(..4) != Some(b"\x00SP\x00") {
        return None;
    }
    let spproto = c_be_u16(payload, 4)?;
    let spreserved = c_be_u16(payload, 6)?;

    let mut tokens = String::from("nng");
    push_if(&mut tokens, "spproto", spproto, 0x0030);
    push_if(&mut tokens, "spreserved", spreserved, 0);

    let end = if payload.len() >= 16 {
        let msglen = usize::try_from(c_be_u64(payload, 8)?).ok()?;
        let mend = 16usize.checked_add(msglen)?;
        if mend <= payload.len() {
            let msgdata = payload.get(16..mend)?;
            push_bytes_if(&mut tokens, "msgdata", msgdata, &[]);
            mend
        } else {
            8
        }
    } else {
        8
    };

    Some(ProtocolDissection {
        protocol: Protocol::Nng,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}
