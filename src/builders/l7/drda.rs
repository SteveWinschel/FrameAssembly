//! Distributed Relational Database Architecture (IBM DRDA / DDM) Layer 7 wire payload builder.
//!
//! This module serializes [`DrdaSpec`] into IBM DRDA Distributed Data Management (DDM) `0xD0` DSS
//! frames transported over TCP port `446`. It constructs compliant `EXCSAT` (`0x1041`, zero-arg
//! default carrying `EXTNAM` `0x115E`), `EXCSATRD` (`0x1443`), `ACCSEC` (`0x106D`), `SECCHK`
//! (`0x106E`), and `ACCRDB` (`0x2001`) messages with exact IBM CP500 EBCDIC parameter payloads.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::*;
use crate::builders::WireContext;

/// Bijective mapping from printable ASCII (`0x20..=0x7E`) to IBM CP500 EBCDIC octets.
const ASCII_TO_CP500: [u8; 95] = [
    0x40, 0x4F, 0x7F, 0x7B, 0x5B, 0x6C, 0x50, 0x7D, 0x4D, 0x5D, 0x5C, 0x4E, 0x6B, 0x60, 0x4B, 0x61,
    0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8, 0xF9, 0x7A, 0x5E, 0x4C, 0x7E, 0x6E, 0x6F,
    0x7C, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6,
    0xD7, 0xD8, 0xD9, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0x4A, 0xE0, 0x5A, 0x5F, 0x6D,
    0x79, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96,
    0x97, 0x98, 0x99, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xC0, 0xBB, 0xD0, 0xA1,
];

/// Encodes printable ASCII text as IBM CP500 EBCDIC bytes (substituting space `0x40` otherwise).
fn encode_ebcdic(raw: &str, min_pad: usize) -> Vec<u8> {
    let decoded = crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw));
    let mut out = Vec::with_capacity(decoded.len().max(min_pad));
    for b in decoded.bytes() {
        if (0x20..=0x7E).contains(&b) {
            out.push(ASCII_TO_CP500[(b - 0x20) as usize]);
        } else {
            out.push(0x40);
        }
    }
    while out.len() < min_pad {
        out.push(0x40);
    }
    out
}

/// Appends a DRDA DDM scalar/string parameter `(len_u16, code_point_u16, data)`.
fn push_drda_param(out: &mut Vec<u8>, code_point: u16, data: &[u8]) {
    let total = 4u16.saturating_add(data.len().min(u16::MAX as usize - 4) as u16);
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(&code_point.to_be_bytes());
    out.extend_from_slice(&data[..(total - 4) as usize]);
}

/// Builds an IBM DRDA DDM `0xD0` DSS payload from `spec` and optional `payload_bytes`.
pub fn build_drda_payload(
    _ctx: &WireContext,
    spec: &DrdaSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let correl_id = spec.correl_id.unwrap_or(1);
    let mut params = Vec::new();

    let (format_byte, code_point) = if spec.is_excsatrd {
        push_drda_param(&mut params, 0x115E, &encode_ebcdic("FRASM", 0));
        if let Some(srv) = spec.srvnam {
            push_drda_param(&mut params, 0x116D, &encode_ebcdic(srv, 0));
        }
        if let Some(rdb) = spec.rdbnam {
            push_drda_param(&mut params, 0x2110, &encode_ebcdic(rdb, 18));
        }
        (0x02u8, 0x1443u16)
    } else if spec.is_accsec {
        push_drda_param(&mut params, 0x11A2, &[0x00, 0x03]);
        push_drda_param(
            &mut params,
            0x2110,
            &encode_ebcdic(spec.rdbnam.unwrap_or("SAMPLE"), 18),
        );
        if let Some(srv) = spec.srvnam {
            push_drda_param(&mut params, 0x116D, &encode_ebcdic(srv, 0));
        }
        (0x01u8, 0x106Du16)
    } else if spec.is_secchk {
        push_drda_param(&mut params, 0x11A2, &[0x00, 0x03]);
        push_drda_param(
            &mut params,
            0x2110,
            &encode_ebcdic(spec.rdbnam.unwrap_or("SAMPLE"), 18),
        );
        if let Some(srv) = spec.srvnam {
            push_drda_param(&mut params, 0x116D, &encode_ebcdic(srv, 0));
        }
        (0x01u8, 0x106Eu16)
    } else if spec.is_accrdb {
        push_drda_param(
            &mut params,
            0x2110,
            &encode_ebcdic(spec.rdbnam.unwrap_or("SAMPLE"), 18),
        );
        push_drda_param(&mut params, 0x112E, &encode_ebcdic("SQL11050", 0));
        if let Some(srv) = spec.srvnam {
            push_drda_param(&mut params, 0x116D, &encode_ebcdic(srv, 0));
        }
        (0x01u8, 0x2001u16)
    } else {
        let _ = spec.is_excsat;
        push_drda_param(&mut params, 0x115E, &encode_ebcdic("FRASM", 0));
        if let Some(srv) = spec.srvnam {
            push_drda_param(&mut params, 0x116D, &encode_ebcdic(srv, 0));
        }
        if let Some(rdb) = spec.rdbnam {
            push_drda_param(&mut params, 0x2110, &encode_ebcdic(rdb, 18));
        }
        (0x01u8, 0x1041u16)
    };

    if !payload_bytes.is_empty() {
        params.extend_from_slice(payload_bytes);
    }

    let ddm_len = 4u16.saturating_add(params.len() as u16);
    let dss_len = 6u16.saturating_add(ddm_len);

    let mut out = Vec::with_capacity(dss_len as usize);
    out.extend_from_slice(&dss_len.to_be_bytes());
    out.push(0xD0);
    out.push(format_byte);
    out.extend_from_slice(&correl_id.to_be_bytes());
    out.extend_from_slice(&ddm_len.to_be_bytes());
    out.extend_from_slice(&code_point.to_be_bytes());
    out.extend_from_slice(&params);
    out
}
