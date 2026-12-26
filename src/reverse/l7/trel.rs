//! Thread Radio Encapsulation Link (TREL) (`trel`) reverse decompiler.
//!
//! Standard: Thread 1.3+ TREL Specification (openthread.io).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if};

/// Default 8-byte extended source MAC address preserved in `DEFAULT_BODY`.
const DEFAULT_SRC: &[u8] = &[0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09];

/// Default 24-byte zero encapsulated frame preserved in `DEFAULT_BODY`.
const DEFAULT_DATA: &[u8] = &[0u8; 24];

/// Attempts to dissect a `trel` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_trel(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let b0 = *payload.first()?;
    if (b0 & 0x18) != 0 {
        return None;
    }
    let version = (b0 >> 5) & 0x07;
    let ackreq = (b0 & 0x04) != 0;
    let ptype = b0 & 0x03;
    if ptype == 3 {
        return None;
    }
    let channel = *payload.get(1)?;
    let panid = c_be_u16(payload, 2)?;
    let packetno = c_be_u32(payload, 4)?;
    let srcaddr = payload.get(8..16)?;
    let (dstaddr, data_off) = if ptype == 1 || ptype == 2 {
        (Some(payload.get(16..24)?), 24usize)
    } else {
        (None, 16usize)
    };
    let data = payload.get(data_off..)?;

    let mut tokens = String::from("trel");
    push_if(&mut tokens, "version", version, 0);
    push_bool_if(&mut tokens, "ackreq", ackreq, false);
    push_if(&mut tokens, "type", ptype, 0);
    push_if(&mut tokens, "channel", channel, 1);
    push_hex(&mut tokens, "panid", u64::from(panid), 1, 4);
    push_if(&mut tokens, "packetno", packetno, 1);
    push_bytes_if(&mut tokens, "srcaddr", srcaddr, DEFAULT_SRC);
    if let Some(dst) = dstaddr {
        push_bytes_if(&mut tokens, "dstaddr", dst, &[0u8; 8]);
    }
    push_bytes_if(&mut tokens, "data", data, DEFAULT_DATA);

    Some(ProtocolDissection {
        protocol: Protocol::Trel,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
