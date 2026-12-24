//! SAP RFC / Gateway Protocol (`saprfc`) reverse decompiler.
//!
//! Standard: SAP Gateway / Remote Function Call (RFC/CPIC).

use alloc::string::String;
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_ip_if, push_str_if};

/// Reads a NUL-padded UTF-8 string field safely.
fn read_fixed_str(slice: &[u8]) -> Option<&str> {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    core::str::from_utf8(slice.get(..end)?).ok()
}

/// Attempts to dissect a `saprfc` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_saprfc(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 62 {
        return None;
    }
    let version = *payload.first()?;
    if !(1..=3).contains(&version) {
        return None;
    }
    let reqtype = *payload.get(1)?;
    let ip_slice = payload.get(2..6)?;
    let address = Ipv4Addr::new(ip_slice[0], ip_slice[1], ip_slice[2], ip_slice[3]);
    let cancel = *payload.get(6)?;
    let lu = read_fixed_str(payload.get(7..15)?)?;
    let convid = read_fixed_str(payload.get(15..23)?)?;
    let cmdapp = *payload.get(23)?;
    let info = *payload.get(24)?;
    let errcode = c_be_u32(payload, 25)?;
    let tp_len = usize::from(*payload.get(61)?);
    if tp_len > 64 {
        return None;
    }
    let mut tp_buf = String::with_capacity(tp_len);
    let params_off = if tp_len > 0 {
        let first = tp_len.min(32);
        tp_buf.push_str(core::str::from_utf8(payload.get(29..29 + first)?).ok()?);
        let extra = tp_len.saturating_sub(32);
        if extra > 0 {
            tp_buf.push_str(
                core::str::from_utf8(payload.get(62..62usize.checked_add(extra)?)?).ok()?,
            );
        }
        62usize.checked_add(extra)?
    } else {
        62usize
    };
    let params = payload.get(params_off..)?;

    let mut tokens = String::from("saprfc");
    push_if(&mut tokens, "version", version, 2);
    push_if(&mut tokens, "reqtype", reqtype, 1);
    push_ip_if(&mut tokens, "address", address, Ipv4Addr::new(10, 0, 0, 1));
    push_if(&mut tokens, "cancel", cancel, 0);
    push_str_if(&mut tokens, "lu", lu, "");
    push_str_if(&mut tokens, "tp", &tp_buf, "");
    push_str_if(&mut tokens, "convid", convid, "");
    push_if(&mut tokens, "cmdapp", cmdapp, 0);
    push_bytes_if(&mut tokens, "params", params, &[]);
    push_if(&mut tokens, "info", info, 0);
    push_if(&mut tokens, "errcode", errcode, 0);

    Some(ProtocolDissection {
        protocol: Protocol::Saprfc,
        tokens,
        residual_payload: alloc::vec::Vec::new(),
        explicit_transport: None,
    })
}
