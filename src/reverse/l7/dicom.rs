//! DICOM Upper Layer Protocol (`dicom`) reverse decompiler.
//!
//! Standard: ISO 12052 / NEMA PS3.8 (DICOM, IANA TCP 104).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Reads one DICOM Upper Layer item (`type, 0x00, len_be16, value`).
fn read_item(data: &[u8], off: usize) -> Option<(u8, &[u8], usize)> {
    let tag = *data.get(off)?;
    let len = usize::from(c_be_u16(data, off + 2)?);
    let start = off.checked_add(4)?;
    let end = start.checked_add(len)?;
    Some((tag, data.get(start..end)?, end))
}

/// Attempts to dissect a `dicom` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dicom(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 6 {
        return None;
    }
    let pdutype = *payload.first()?;
    if !(1..=7).contains(&pdutype) || payload.get(1) != Some(&0x00) {
        return None;
    }
    let pdu_len = usize::try_from(c_be_u32(payload, 2)?).ok()?;
    let end = 6usize.checked_add(pdu_len)?;
    let inner = payload.get(6..end)?;

    let mut tokens = String::from("dicom");
    push_if(&mut tokens, "pdutype", pdutype, 1);

    match pdutype {
        1 | 2 => {
            if inner.len() < 68 {
                return None;
            }
            let dicomver = c_be_u16(inner, 0)?;
            let calledae = core::str::from_utf8(inner.get(4..20)?)
                .ok()?
                .trim_end_matches(' ');
            let callingae = core::str::from_utf8(inner.get(20..36)?)
                .ok()?
                .trim_end_matches(' ');
            push_if(&mut tokens, "dicomver", dicomver, 1);
            push_str_if(&mut tokens, "calledae", calledae, "ANY-SCP");
            push_str_if(&mut tokens, "callingae", callingae, "SCU");

            let mut appctx = "1.2.840.10008.3.1.1.1";
            let mut pcid = 1u8;
            let mut abstractsyntax = "1.2.840.10008.1.1";
            let mut transfersyntax = "1.2.840.10008.1.2";
            let mut maxpdu = 16384u32;
            let mut impluid = "1.2.826.0.1.3680043.2.1143";
            let mut implver = "";

            let mut pos = 68usize;
            while pos < inner.len() {
                let (tag, val, next) = read_item(inner, pos)?;
                match tag {
                    0x10 => appctx = core::str::from_utf8(val).ok()?,
                    0x20 | 0x21 => {
                        pcid = *val.first()?;
                        let mut p = 4usize;
                        while p < val.len() {
                            let (stag, sval, snext) = read_item(val, p)?;
                            match stag {
                                0x30 => abstractsyntax = core::str::from_utf8(sval).ok()?,
                                0x40 => transfersyntax = core::str::from_utf8(sval).ok()?,
                                _ => {}
                            }
                            p = snext;
                        }
                    }
                    0x50 => {
                        let mut p = 0usize;
                        while p < val.len() {
                            let (stag, sval, snext) = read_item(val, p)?;
                            match stag {
                                0x51 if sval.len() == 4 => maxpdu = c_be_u32(sval, 0)?,
                                0x52 => impluid = core::str::from_utf8(sval).ok()?,
                                0x55 => implver = core::str::from_utf8(sval).ok()?,
                                _ => {}
                            }
                            p = snext;
                        }
                    }
                    _ => {}
                }
                pos = next;
            }
            push_str_if(&mut tokens, "appctx", appctx, "1.2.840.10008.3.1.1.1");
            push_if(&mut tokens, "pcid", pcid, 1);
            push_str_if(
                &mut tokens,
                "abstractsyntax",
                abstractsyntax,
                "1.2.840.10008.1.1",
            );
            push_str_if(
                &mut tokens,
                "transfersyntax",
                transfersyntax,
                "1.2.840.10008.1.2",
            );
            push_if(&mut tokens, "maxpdu", maxpdu, 16384);
            push_str_if(
                &mut tokens,
                "impluid",
                impluid,
                "1.2.826.0.1.3680043.2.1143",
            );
            push_str_if(&mut tokens, "implver", implver, "");
        }
        3 if inner.len() >= 4 => {
            push_if(&mut tokens, "rejectresult", *inner.get(1)?, 1);
        }
        4 if inner.len() >= 6 => {
            push_if(&mut tokens, "pcid", *inner.get(4)?, 1);
        }
        7 if inner.len() >= 4 => {
            push_if(&mut tokens, "abortreason", *inner.get(3)?, 0);
        }
        5 | 6 => {}
        _ => return None,
    }

    Some(ProtocolDissection {
        protocol: Protocol::Dicom,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}
