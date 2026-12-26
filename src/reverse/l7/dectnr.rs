//! DECT-2020 New Radio (NR+) (`dectnr`) reverse decompiler.
//!
//! Standard: ETSI TS 103 636-4 DECT-2020 NR+ MAC/PHY.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, sd};

/// Attempts to dissect a `dectnr` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dectnr(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let b0 = *payload.first()?;
    let hdrfmt = (b0 >> 5) & 0x07;
    let lentype = (b0 >> 4) & 0x01;
    let pktlen = b0 & 0x0F;
    let shortnwid = *payload.get(1)?;
    let txid = c_be_u16(payload, 2)?;
    let macpdu = payload.get(4..).unwrap_or(&[]);

    let mut t = String::from("dectnr");
    push_if(&mut t, "hdrfmt", hdrfmt, 0);
    push_if(&mut t, "lentype", lentype, 0);
    push_if(&mut t, "pktlen", pktlen, 0);
    push_hex(&mut t, "shortnwid", u64::from(shortnwid), 0, 2);
    push_hex(&mut t, "txid", u64::from(txid), 0, 4);
    push_bytes_if(
        &mut t,
        "macpdu",
        macpdu,
        crate::builders::l7::dectnr::DEFAULT_MACPDU,
    );
    Some(sd(Protocol::Dectnr, t, Vec::new()))
}
