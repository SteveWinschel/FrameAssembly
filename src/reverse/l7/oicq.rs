//! Tencent OICQ / QQ Instant Messaging (`oicq`) reverse decompiler.
//!
//! Standard: Tencent OICQ/QQ wire spec (Wireshark packet-oicq.c).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Default OICQ client version tag (`0x062E`).
const DEFAULT_VERSION: u16 = 0x062E;
/// Default OICQ command opcode (`0x0022`).
const DEFAULT_COMMAND: u16 = 0x0022;
/// Default OICQ sequence number (`1`).
const DEFAULT_SEQNUM: u16 = 1;
/// Default OICQ numeric user ID (`0x01020304`).
const DEFAULT_QQID: u32 = 0x0102_0304;
/// Default OICQ body bytes.
const DEFAULT_DATA: &[u8] = &[0x00, 0x00, 0x00, 0x00];

/// Attempts to dissect a `oicq` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_oicq(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 || payload.first() != Some(&0x02) || payload.last() != Some(&0x03) {
        return None;
    }
    let version = c_be_u16(payload, 1)?;
    let command = c_be_u16(payload, 3)?;
    let seqnum = c_be_u16(payload, 5)?;
    let qqid = c_be_u32(payload, 7)?;
    let data = payload.get(11..payload.len() - 1)?;

    let mut tokens = String::from("oicq");
    push_if(&mut tokens, "version", version, DEFAULT_VERSION);
    push_if(&mut tokens, "command", command, DEFAULT_COMMAND);
    push_if(&mut tokens, "seqnum", seqnum, DEFAULT_SEQNUM);
    push_if(&mut tokens, "qqid", qqid, DEFAULT_QQID);
    push_bytes_if(&mut tokens, "data", data, DEFAULT_DATA);

    Some(ProtocolDissection {
        protocol: Protocol::Oicq,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
