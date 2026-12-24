//! IP Device Control (SS7 over IP) (`ipdc`) reverse decompiler.
//!
//! Standard: Bellcore/Telcordia IPDC.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if};
use alloc::string::String;
use alloc::vec::Vec;

/// Attempts to dissect a `ipdc` payload back into canonical `.frasm` tokens.
///
/// Guarded strictly against ASCII IRC traffic on shared TCP port `6668`.
pub(crate) fn dissect_ipdc(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 || payload.first() != Some(&0x00) {
        return None;
    }
    let plen = usize::from(c_be_u16(payload, 0)?);
    if plen < 6 || 2 + plen > payload.len() {
        return None;
    }
    let protid = *payload.get(2)?;
    let version = *payload.get(3)?;
    let recvseq = *payload.get(4)?;
    let sendseq = *payload.get(5)?;
    let msgcode = c_be_u16(payload, 6)?;
    let end = 2 + plen;

    let mut tokens = String::from("ipdc");
    push_if(&mut tokens, "protid", protid, 0);
    push_if(&mut tokens, "version", version, 0);
    push_if(&mut tokens, "recvseq", recvseq, 0);
    push_if(&mut tokens, "sendseq", sendseq, 0);
    match msgcode {
        0 => {}
        0x0001 => push_flag_if(&mut tokens, "keepalive", true),
        0x0010 => push_flag_if(&mut tokens, "arq", true),
        0x0020 => push_flag_if(&mut tokens, "rel", true),
        other => push_if(&mut tokens, "msgcode", other, 0),
    }
    let mut pos = 8usize;
    if pos + 4 <= end
        && let Some(tid) = c_be_u32(payload, pos)
        && tid != 0
    {
        push_if(&mut tokens, "transid", tid, 0);
        pos += 4;
    }
    push_bytes_if(&mut tokens, "tags", payload.get(pos..end)?, &[]);
    Some(ProtocolDissection {
        protocol: Protocol::Ipdc,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
