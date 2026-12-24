//! Multimedia Internet KEYing (MIKEY) (`mikey`) reverse decompiler.
//!
//! Standard: RFC 3830 (TCP/UDP `2269`).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};
use alloc::string::{String, ToString};

/// Formats a MIKEY data type byte.
fn datatype_name(val: u8) -> String {
    match val {
        0 => String::from("psk"),
        1 => String::from("pskver"),
        2 => String::from("pubkey"),
        3 => String::from("pubkeyver"),
        4 => String::from("dhinit"),
        5 => String::from("dhresp"),
        6 => String::from("error"),
        other => other.to_string(),
    }
}

/// Attempts to dissect a `mikey` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mikey(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 10 || payload.first() != Some(&1) {
        return None;
    }
    let version = *payload.first()?;
    let datatype = *payload.get(1)?;
    let nextpayload = *payload.get(2)?;
    let b3 = *payload.get(3)?;
    let csbid = c_be_u32(payload, 4)?;
    let cscount = *payload.get(8)?;
    let csmaptype = *payload.get(9)?;

    let mut t = String::from("mikey");
    push_if(&mut t, "version", version, 1);
    let dt = datatype_name(datatype);
    push_str_if(&mut t, "datatype", &dt, "psk");
    push_if(&mut t, "nextpayload", nextpayload, 0);
    push_bool_if(&mut t, "vbit", (b3 & 0x80) != 0, false);
    push_if(&mut t, "prffunc", b3 & 0x7F, 0);
    push_if(&mut t, "csbid", csbid, 0x1234_5678);
    push_if(&mut t, "cscount", cscount, 0);
    push_if(&mut t, "csmaptype", csmaptype, 0);
    push_bytes_if(&mut t, "data", payload.get(10..)?, &[]);

    Some(sd(Protocol::Mikey, t, alloc::vec![]))
}
