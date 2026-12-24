//! Remote Packet Capture (RPCAP) (`rpcap`) reverse decompiler.
//!
//! Standard: WinPcap/Npcap Remote Packet Capture Protocol (Wireshark packet-rpcap.c).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `rpcap` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rpcap(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 || *payload.first()? != 0 {
        return None;
    }
    let msgtype = *payload.get(1)?;
    let value = c_be_u16(payload, 2)?;
    let length = usize::try_from(c_be_u32(payload, 4)?).ok()?;
    let end = 8usize.checked_add(length)?;
    let data = payload.get(8..end)?;
    let residual = payload.get(end..)?;

    let mut tokens = String::from("rpcap");
    push_if(&mut tokens, "msgtype", msgtype, 2);
    push_if(&mut tokens, "value", value, 0);
    push_bytes_if(&mut tokens, "data", data, &[]);

    Some(ProtocolDissection {
        protocol: Protocol::Rpcap,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
