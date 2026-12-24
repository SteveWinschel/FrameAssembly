//! 3GPP W1AP (NG-RAN ng-eNB CU-DU) (`w1ap`) reverse decompiler.
//!
//! Standard: 3GPP TS 37.473 (<https://www.3gpp.org/ftp/Specs/archive/37_series/37.473/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Default APER-encoded ProtocolIEs payload (3 zero bytes in `DEFAULT_BODY`).
const DEFAULT_IES: &[u8] = &[0x00, 0x00, 0x00];

/// Reads an ITU-T X.691 APER open-type length determinant starting at `off`.
fn read_aper_len(data: &[u8], off: usize) -> Option<(usize, usize)> {
    let b0 = *data.get(off)?;
    if b0 < 0x80 {
        Some((usize::from(b0), off + 1))
    } else if (b0 & 0xC0) == 0x80 {
        let len = usize::from(c_be_u16(data, off)? & 0x3FFF);
        Some((len, off + 2))
    } else {
        None
    }
}

/// Attempts to dissect a `w1ap` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_w1ap(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let pdukind = match *payload.first()? {
        0x00 => 0u8,
        0x20 => 1u8,
        0x40 => 2u8,
        _ => return None,
    };
    let proccode = *payload.get(1)?;
    if proccode > 63 {
        return None;
    }
    let criticality = match *payload.get(2)? {
        0x00 => 0u8,
        0x40 => 1u8,
        0x80 => 2u8,
        _ => return None,
    };
    let (ies_len, start) = read_aper_len(payload, 3)?;
    let end = start.checked_add(ies_len)?;
    let ies = payload.get(start..end)?;
    let residual = payload.get(end..)?;

    let mut tokens = String::from("w1ap");
    push_if(&mut tokens, "pdukind", pdukind, 0);
    push_if(&mut tokens, "proccode", proccode, 0);
    push_if(&mut tokens, "criticality", criticality, 0);
    push_bytes_if(&mut tokens, "ies", ies, DEFAULT_IES);

    Some(ProtocolDissection {
        protocol: Protocol::W1ap,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
