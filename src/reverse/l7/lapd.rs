//! ITU-T Q.921 LAPD over UDP (`lapd`) reverse decompiler.
//!
//! Standard: ITU-T Recommendation Q.921 (LAPD carried over UDP).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::push_bool_if;

/// Attempts to dissect a `lapd` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_lapd(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 3 {
        return None;
    }
    let b0 = *payload.first()?;
    let b1 = *payload.get(1)?;
    if (b0 & 0x01) != 0 || (b1 & 0x01) != 1 {
        return None;
    }
    let sapi = b0 >> 2;
    let cr = (b0 & 0x02) != 0;
    let tei = b1 >> 1;
    let c0 = *payload.get(2)?;

    let (ftype, sendseq, nr, pf, tail_off) = if (c0 & 0x01) == 0 {
        let c1 = *payload.get(3)?;
        (0u8, c0 >> 1, c1 >> 1, (c1 & 0x01) != 0, 4usize)
    } else if c0 == 0x01 {
        let c1 = *payload.get(3)?;
        (1u8, 0u8, c1 >> 1, (c1 & 0x01) != 0, 4usize)
    } else if (c0 & !0x10) == 0x03 {
        (2u8, 0u8, 0u8, (c0 & 0x10) != 0, 3usize)
    } else {
        return None;
    };

    let mut out = String::from("lapd");
    if sapi != 0 {
        let _ = write!(out, " sapi {sapi}");
    }
    push_bool_if(&mut out, "cr", cr, true);
    if tei != 0 {
        let _ = write!(out, " tei {tei}");
    }
    if ftype != 1 {
        let _ = write!(out, " ftype {ftype}");
    }
    if ftype == 0 && sendseq != 0 {
        let _ = write!(out, " sendseq {sendseq}");
    }
    if ftype != 2 && nr != 0 {
        let _ = write!(out, " nr {nr}");
    }
    push_bool_if(&mut out, "pf", pf, false);

    Some(ProtocolDissection {
        protocol: Protocol::Lapd,
        tokens: out,
        residual_payload: payload.get(tail_off..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
