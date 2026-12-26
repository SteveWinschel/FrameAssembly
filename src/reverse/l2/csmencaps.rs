//! Mindspeed CSM Encapsulation Protocol (`csmencaps`) reverse decompiler.
//!
//! Standard: Mindspeed CSM_ENCAPS VoIP DSP Control (EtherType 0x889B).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, bytes_to_hex_lower};

/// Attempts to dissect a `csmencaps` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_csmencaps(payload: &[u8]) -> Option<ProtocolDissection> {
    let hdr = payload.get(..46)?;
    if hdr[11] != 0 {
        return None;
    }
    let opcode = u16::from_be_bytes(hdr.get(0..2)?.try_into().ok()?);
    let seqnum = hdr[2];
    let ctrl = hdr[3];
    let channel = u16::from_be_bytes(hdr.get(4..6)?.try_into().ok()?);
    let index = u16::from_be_bytes(hdr.get(6..8)?.try_into().ok()?);
    let length = hdr[8];
    let classid = hdr[9];
    let typeid = hdr[10];
    let data = hdr.get(12..46)?;

    let mut tokens = String::from("csmencaps");
    if opcode != 0 {
        let _ = write!(tokens, " opcode {opcode}");
    }
    if seqnum != 0 {
        let _ = write!(tokens, " seqnum {seqnum}");
    }
    if ctrl != 0 {
        let _ = write!(tokens, " ctrl {ctrl}");
    }
    if channel != 0 {
        let _ = write!(tokens, " channel {channel}");
    }
    if index != 0 {
        let _ = write!(tokens, " index {index}");
    }
    if length != 0 {
        let _ = write!(tokens, " length {length}");
    }
    if classid != 0 {
        let _ = write!(tokens, " classid {classid}");
    }
    if typeid != 0 {
        let _ = write!(tokens, " typeid {typeid}");
    }
    if let Some(last_nz) = data.iter().rposition(|&b| b != 0) {
        let _ = write!(
            tokens,
            " data \"{}\"",
            bytes_to_hex_lower(&data[..=last_nz])
        );
    }
    Some(ProtocolDissection {
        protocol: Protocol::Csmencaps,
        tokens,
        residual_payload: payload.get(46..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
