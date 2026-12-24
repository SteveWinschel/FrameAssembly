//! ECHONET Lite Smart Home/Energy (`echonetlite`) reverse decompiler.
//!
//! Standard: ECHONET Lite Specification v1.14 (<https://echonet.jp/spec_v114_lite_en/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect an `echonetlite` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_echonetlite(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 || payload[0] != 0x10 || !matches!(payload[1], 0x81 | 0x82) {
        return None;
    }
    let mut t = String::from("echonetlite");
    push_if(&mut t, "ehd2", payload[1], 0x81);
    push_if(&mut t, "tid", c_be_u16(payload, 2)?, 1);
    push_bytes_if(
        &mut t,
        "seoj",
        payload.get(4..7)?,
        crate::builders::l7::echonetlite::DEFAULT_SEOJ,
    );
    push_bytes_if(
        &mut t,
        "deoj",
        payload.get(7..10)?,
        crate::builders::l7::echonetlite::DEFAULT_DEOJ,
    );
    push_if(&mut t, "esv", payload[10], 0x62);
    push_if(&mut t, "opc", payload[11], 1);
    let end = if payload.len() >= 14 {
        let epc = payload[12];
        let pdc = usize::from(payload[13]);
        let edt_end = 14usize.checked_add(pdc)?;
        let edt = payload.get(14..edt_end)?;
        push_if(&mut t, "epc", epc, 0x80);
        push_bytes_if(&mut t, "edt", edt, &[]);
        edt_end
    } else {
        12
    };
    Some(sd(
        Protocol::Echonetlite,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
