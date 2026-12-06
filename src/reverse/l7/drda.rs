//! Distributed Relational Database Architecture (IBM DRDA / DDM) Layer 7 reverse decompiler.
//!
//! This module implements fuzz-safe reverse dissection for `drda` packets on TCP ports `446` and
//! `50000`. It validates the 6-byte `0xD0` DSS header, DDM length consistency, and code points
//! (`EXCSAT`, `EXCSATRD`, `ACCSEC`, `SECCHK`, `ACCRDB`), decodes IBM CP500 EBCDIC `SRVNAM`
//! (`0x116D`) and `RDBNAM` (`0x2110`) parameters back into ASCII, and preserves custom trailing
//! bytes in `residual_payload`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::{Protocol, TransportProto};
use crate::reverse::{ProtocolDissection, push_if};

use super::{checked_be_u16, push_str_if, push_str_mod};

/// Bijective mapping from printable ASCII (`0x20..=0x7E`) to IBM CP500 EBCDIC octets.
const ASCII_TO_CP500: [u8; 95] = [
    0x40, 0x4F, 0x7F, 0x7B, 0x5B, 0x6C, 0x50, 0x7D, 0x4D, 0x5D, 0x5C, 0x4E, 0x6B, 0x60, 0x4B, 0x61,
    0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8, 0xF9, 0x7A, 0x5E, 0x4C, 0x7E, 0x6E, 0x6F,
    0x7C, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6,
    0xD7, 0xD8, 0xD9, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0x4A, 0xE0, 0x5A, 0x5F, 0x6D,
    0x79, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96,
    0x97, 0x98, 0x99, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xC0, 0xBB, 0xD0, 0xA1,
];

/// Decodes IBM CP500 EBCDIC octets into an ASCII string, rejecting unmapped bytes.
fn decode_ebcdic(bytes: &[u8]) -> Option<String> {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        let idx = ASCII_TO_CP500.iter().position(|&e| e == b)?;
        out.push((0x20 + idx as u8) as char);
    }
    Some(out)
}

/// Dissects an IBM DRDA DDM `0xD0` DSS frame over TCP or universal carriers on ports `446`/`50000`.
pub(crate) fn dissect_drda(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    if !(transport == TransportProto::Tcp || transport.is_universal_carrier())
        || !(matches!(src_port, 446 | 50000) || matches!(dst_port, 446 | 50000))
        || payload.len() < 10
    {
        return None;
    }

    let dss_len = checked_be_u16(payload, 0)? as usize;
    if dss_len != payload.len() || payload[2] != 0xD0 {
        return None;
    }
    let fmt = payload[3];
    let correl_id = checked_be_u16(payload, 4)?;
    let ddm_len = checked_be_u16(payload, 6)? as usize;
    let cp = checked_be_u16(payload, 8)?;
    if ddm_len < 4 || 6usize.checked_add(ddm_len)? != dss_len {
        return None;
    }

    let mode_kw = match (fmt, cp) {
        (0x01, 0x1041) => "",
        (0x02, 0x1443) => " excsatrd",
        (0x01, 0x106D) => " accsec",
        (0x01, 0x106E) => " secchk",
        (0x01, 0x2001) => " accrdb",
        _ => return None,
    };

    let mut pos = 10usize;
    let mut srvnam: Option<String> = None;
    let mut rdbnam: Option<String> = None;
    let mut residual = Vec::new();
    let mut saw_default_extnam = false;

    while pos + 4 <= payload.len() {
        let plen = checked_be_u16(payload, pos)? as usize;
        let pcp = checked_be_u16(payload, pos + 2)?;
        if plen < 4 || pos.checked_add(plen)? > payload.len() {
            break;
        }
        let pval = payload.get(pos + 4..pos + plen)?;
        match pcp {
            0x115E if !saw_default_extnam && pval == [0xC6, 0xD9, 0xC1, 0xE2, 0xD4] => {
                saw_default_extnam = true;
            }
            0x116D if srvnam.is_none() => {
                srvnam = Some(decode_ebcdic(pval)?);
            }
            0x2110 if rdbnam.is_none() => {
                let mut trimmed = pval;
                while trimmed.len() <= 18 && trimmed.last() == Some(&0x40) {
                    trimmed = &trimmed[..trimmed.len() - 1];
                }
                rdbnam = Some(decode_ebcdic(trimmed)?);
            }
            0x11A2 if matches!(cp, 0x106D | 0x106E) && pval == [0x00, 0x03] => {}
            0x112E if cp == 0x2001 && pval == [0xE2, 0xD8, 0xD3, 0xF1, 0xF1, 0xF0, 0xF5, 0xF0] => {}
            _ => {
                residual.extend_from_slice(payload.get(pos..)?);
                pos = payload.len();
                break;
            }
        }
        pos += plen;
    }
    if pos < payload.len() {
        residual.extend_from_slice(payload.get(pos..)?);
    }

    let mut tokens = String::from("drda");
    tokens.push_str(mode_kw);
    push_if(&mut tokens, "correlid", correl_id, 1);
    if let Some(srv) = &srvnam {
        push_str_mod(&mut tokens, "srvnam", srv);
    }
    if let Some(rdb) = &rdbnam {
        if matches!(cp, 0x106D | 0x106E | 0x2001) {
            push_str_if(&mut tokens, "rdbnam", rdb, "SAMPLE");
        } else {
            push_str_mod(&mut tokens, "rdbnam", rdb);
        }
    }

    Some(ProtocolDissection {
        protocol: Protocol::Drda,
        tokens,
        residual_payload: residual,
        explicit_transport: None,
    })
}
