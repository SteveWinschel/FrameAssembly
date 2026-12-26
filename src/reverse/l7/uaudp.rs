//! Alcatel-Lucent Universal Alcatel over UDP (`uaudp`) reverse decompiler.
//!
//! Standard: Alcatel-Lucent UA/UDP (UDP 32000/32512, Wireshark packet-uaudp.c).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `uaudp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_uaudp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 3 || payload.get(2) != Some(&0x00) {
        return None;
    }
    let opcode = *payload.first()?;
    if opcode > 15 {
        return None;
    }
    let version = *payload.get(1)?;
    let mut tokens = String::from("uaudp");
    push_if(&mut tokens, "opcode", opcode, 0);
    push_if(&mut tokens, "version", version, 0);

    let mut pos = 3usize;
    while let (Some(&t), Some(&l)) = (payload.get(pos), payload.get(pos + 1)) {
        match (t, l) {
            (0x02, 2) => {
                let v = c_be_u16(payload, pos + 2)?;
                let _ = write!(tokens, " winsize {v}");
                pos = pos.checked_add(4)?;
            }
            (0x03, 2) => {
                let v = c_be_u16(payload, pos + 2)?;
                let _ = write!(tokens, " mtu {v}");
                pos = pos.checked_add(4)?;
            }
            (0x04, 1) => {
                let v = *payload.get(pos + 2)?;
                let _ = write!(tokens, " qostos {v}");
                pos = pos.checked_add(3)?;
            }
            (0x05, 2) => {
                let v = c_be_u16(payload, pos + 2)? & 0x0FFF;
                let _ = write!(tokens, " qosvlid {v}");
                pos = pos.checked_add(4)?;
            }
            (0x06, 1) => {
                let v = *payload.get(pos + 2)? & 0x07;
                let _ = write!(tokens, " qospri {v}");
                pos = pos.checked_add(3)?;
            }
            _ => break,
        }
    }
    push_bytes_if(&mut tokens, "data", payload.get(pos..)?, &[]);

    Some(ProtocolDissection {
        protocol: Protocol::Uaudp,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
