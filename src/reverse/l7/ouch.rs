//! Nasdaq OUCH Order Entry (`ouch`) reverse decompiler.
//!
//! Standard: Nasdaq OUCH 4.2 Protocol Specification.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u32;
use crate::reverse::l7::is_printable_ascii_str;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `ouch` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ouch(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 50 || payload.get(43..45)? != *b"ON" {
        return None;
    }
    let mt = *payload.first()?;
    if !mt.is_ascii_uppercase() {
        return None;
    }
    let buysell = *payload.get(15)?;
    if !matches!(buysell, b'B' | b'S' | b'T' | b'E') {
        return None;
    }
    let msgtype = is_printable_ascii_str(payload.get(..1)?)?;
    let ordertoken = is_printable_ascii_str(payload.get(1..15)?)?.trim_end();
    let buysell_s = is_printable_ascii_str(payload.get(15..16)?)?;
    let shares = c_be_u32(payload, 16)?;
    let stock = is_printable_ascii_str(payload.get(20..28)?)?.trim_end();
    let price = c_be_u32(payload, 28)?;
    let tif = c_be_u32(payload, 32)?;
    let firm = is_printable_ascii_str(payload.get(36..40)?)?.trim_end();
    let display = is_printable_ascii_str(payload.get(40..41)?)?;
    let capacity = is_printable_ascii_str(payload.get(41..42)?)?;
    let iso = is_printable_ascii_str(payload.get(42..43)?)?.trim_end();
    let minqty = c_be_u32(payload, 45)?;
    let crosstype = is_printable_ascii_str(payload.get(49..50)?)?;
    let mut t = String::from("ouch");
    push_str_if(&mut t, "msgtype", msgtype, "O");
    push_str_if(&mut t, "ordertoken", ordertoken, "00000000000001");
    push_str_if(&mut t, "buysell", buysell_s, "B");
    push_if(&mut t, "shares", shares, 100);
    push_str_if(&mut t, "stock", stock, "AAPL");
    push_if(&mut t, "price", price, 1_000_000);
    push_if(&mut t, "tif", tif, 99_999);
    push_str_if(&mut t, "firm", firm, "");
    push_str_if(&mut t, "display", display, "Y");
    push_str_if(&mut t, "capacity", capacity, "N");
    push_str_if(&mut t, "iso", iso, "");
    push_if(&mut t, "minqty", minqty, 0);
    push_str_if(&mut t, "crosstype", crosstype, "N");
    Some(sd(Protocol::Ouch, t, payload.get(50..)?.to_vec()))
}
