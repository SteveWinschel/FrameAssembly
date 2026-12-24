//! IEC 61850-90-5 Routable Sampled Values (R-SV) (`rsv`) reverse decompiler.
//!
//! Standard: IEC 61850-90-5:2012 (<https://webstore.iec.ch/publication/6024>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, read_der_tlv};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Decodes a 1..=4 byte big-endian unsigned integer slice.
fn read_be_uint(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || bytes.len() > 4 {
        return None;
    }
    let mut acc = 0u32;
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
    }
    Some(acc)
}

/// Attempts to dissect a `rsv` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rsv(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 39
        || payload.get(..3) != Some(&[0x01, 0x40, 0xA2])
        || *payload.get(32)? != 0xA2
    {
        return None;
    }
    let spduseq = c_be_u32(payload, 8)?;
    let vernum = c_be_u16(payload, 12)?;
    let timeofkey = c_be_u32(payload, 14)?;
    let timetonext = c_be_u16(payload, 18)?;
    let secflags = c_be_u16(payload, 20)?;
    let keyid = c_be_u32(payload, 22)?;

    let (sav_tag, sav_val, sav_end) = read_der_tlv(payload, 37)?;
    if sav_tag != 0x60 {
        return None;
    }
    let mut off = 0usize;
    let mut svid = "SV01";
    let mut smpcnt = 1u16;
    let mut confrev = 1u32;
    let mut smpsynch = 0u8;
    while off < sav_val.len() {
        let (t, v, next) = read_der_tlv(sav_val, off)?;
        off = next;
        if t == 0xA2 {
            let (at, av, _) = read_der_tlv(v, 0)?;
            if at != 0x30 {
                return None;
            }
            let mut aoff = 0usize;
            while aoff < av.len() {
                let (ft, fv, anext) = read_der_tlv(av, aoff)?;
                aoff = anext;
                match ft {
                    0x80 => svid = core::str::from_utf8(fv).ok()?,
                    0x82 => smpcnt = u16::try_from(read_be_uint(fv)?).ok()?,
                    0x83 => confrev = read_be_uint(fv)?,
                    0x85 => smpsynch = *fv.first()?,
                    _ => return None,
                }
            }
        }
    }

    let mut tokens = String::from("rsv");
    push_if(&mut tokens, "spduseq", spduseq, 1);
    push_if(&mut tokens, "vernum", vernum, 1);
    push_if(&mut tokens, "timeofkey", timeofkey, 0);
    push_if(&mut tokens, "timetonext", timetonext, 0);
    push_if(&mut tokens, "secflags", secflags, 0);
    push_if(&mut tokens, "keyid", keyid, 0);
    push_str_if(&mut tokens, "svid", svid, "SV01");
    push_if(&mut tokens, "smpcnt", smpcnt, 1);
    push_if(&mut tokens, "confrev", confrev, 1);
    push_if(&mut tokens, "smpsynch", smpsynch, 0);

    Some(ProtocolDissection {
        protocol: Protocol::Rsv,
        tokens,
        residual_payload: payload.get(sav_end..)?.to_vec(),
        explicit_transport: None,
    })
}
