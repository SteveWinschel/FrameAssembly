//! Real Data Transport (RDT) (`rdt`) reverse decompiler.
//!
//! Standard: RealNetworks RDT Protocol (UDP 6970).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `rdt` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rdt(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let f1 = *payload.first()?;
    let f2 = *payload.get(1)?;
    let lengthincl = (f1 & 0x80) != 0;
    let needreliable = (f1 & 0x40) != 0;
    let streamid = (f1 >> 1) & 0x1F;
    let isreliable = (f1 & 0x01) != 0;
    let backtoback = (f2 & 0x80) != 0;
    let slowdata = (f2 & 0x40) != 0;
    let asmrule = f2 & 0x3F;
    let rdtseq = c_be_u16(payload, 2)?;
    let timestamp = c_be_u32(payload, 4)?;
    let body = payload.get(8..)?;

    let mut tokens = String::from("rdt");
    push_bool_if(&mut tokens, "lengthincl", lengthincl, false);
    push_bool_if(&mut tokens, "needreliable", needreliable, false);
    push_if(&mut tokens, "streamid", streamid, 0);
    push_bool_if(&mut tokens, "isreliable", isreliable, false);
    push_if(&mut tokens, "rdtseq", rdtseq, 1);
    push_bool_if(&mut tokens, "backtoback", backtoback, false);
    push_bool_if(&mut tokens, "slowdata", slowdata, false);
    push_if(&mut tokens, "asmrule", asmrule, 0);
    push_if(&mut tokens, "timestamp", timestamp, 0);
    push_bytes_if(&mut tokens, "bodyhex", body, &[0u8; 6]);

    Some(ProtocolDissection {
        protocol: Protocol::Rdt,
        tokens,
        residual_payload: alloc::vec::Vec::new(),
        explicit_transport: None,
    })
}
