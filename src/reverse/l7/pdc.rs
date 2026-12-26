//! PDC (Private Data Channel / IEEE C37.118 Predecessor) (`pdc`) reverse decompiler.
//!
//! Standard: BPA PDCstream Protocol (Wireshark packet-pdc.c).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::builders::l7::pdc::DEFAULT_DATA;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, sd};

/// Attempts to dissect a `pdc` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pdc(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 5 {
        return None;
    }
    let li = c_be_u16(payload, 0)?;
    let mpducode = *payload.get(2)?;
    let cdt = *payload.get(3)?;
    let state = *payload.get(4)?;
    let data = payload.get(5..)?;
    let mut t = String::from("pdc");
    push_hex(&mut t, "li", u64::from(li), 0x0102, 4);
    push_if(&mut t, "mpducode", mpducode, 0x03);
    push_if(&mut t, "cdt", cdt, 0x04);
    push_if(&mut t, "state", state, 0x05);
    push_bytes_if(&mut t, "data", data, &DEFAULT_DATA);
    Some(sd(Protocol::Pdc, t, Vec::new()))
}
