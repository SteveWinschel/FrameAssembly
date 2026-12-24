//! Modbus RTU over TCP/UDP (`mbrtu`) reverse decompiler.
//!
//! Standard: Modbus Serial Line Protocol v1.02 (RTU CRC-16 over TCP/UDP).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::builders::carriers::crc16_modbus;
use crate::reverse::carriers::{c_be_u16, c_le_u16, push_bool_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `mbrtu` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mbrtu(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 5 {
        return None;
    }
    let body_end = payload.len() - 2;
    let body = payload.get(..body_end)?;
    let wire_crc = c_le_u16(payload, body_end)?;
    let calc_crc = crc16_modbus(body);
    let unitid = *body.first()?;
    let func_raw = *body.get(1)?;

    let mut tokens = String::from("mbrtu");
    push_if(&mut tokens, "unitid", unitid, 1);

    if (func_raw & 0x80) != 0 && body.len() == 3 {
        let func = func_raw & 0x7F;
        let errcode = *body.get(2)?;
        push_if(&mut tokens, "func", func, 3);
        push_if(&mut tokens, "errcode", errcode, 0);
    } else if body.len() == 5 && *body.get(2)? == 2 {
        let count = c_be_u16(body, 3)?;
        push_if(&mut tokens, "func", func_raw, 3);
        push_bool_if(&mut tokens, "isresponse", true, false);
        push_if(&mut tokens, "count", count, 2);
    } else if body.len() == 6 {
        let addr = c_be_u16(body, 2)?;
        let count = c_be_u16(body, 4)?;
        push_if(&mut tokens, "func", func_raw, 3);
        push_if(&mut tokens, "addr", addr, 0);
        push_if(&mut tokens, "count", count, 2);
    } else {
        return None;
    }

    if wire_crc != calc_crc {
        push_if(&mut tokens, "crc16", wire_crc, 0);
    }

    Some(ProtocolDissection {
        protocol: Protocol::Mbrtu,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
