//! PacketCable Call Content Connection (pkt_ccc) (`pktccc`) reverse decompiler.
//!
//! Standard: PacketCable 1.5 Electronic Surveillance CCC (PKT-SP-ESP).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Default intercepted RTP/media bytes.
const DEFAULT_DATA: &[u8] = &[
    0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xA0, 0x12, 0x34, 0x56, 0x78, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];

/// Attempts to dissect a `pktccc` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pktccc(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let cccid = c_be_u32(payload, 0)?;
    let ts = c_be_u32(payload, 4)?;
    let data = payload.get(8..)?;

    let mut tokens = String::from("pktccc");
    push_if(&mut tokens, "cccid", cccid, 1);
    push_if(&mut tokens, "ts", ts, 0);
    push_bytes_if(&mut tokens, "data", data, DEFAULT_DATA);

    Some(ProtocolDissection {
        protocol: Protocol::Pktccc,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
