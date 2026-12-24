//! Aerospike Wire Protocol (`aerospike`) reverse decompiler.
//!
//! Standard: Aerospike Wire Protocol Docs (<https://github.com/aerospike/aerospike-server>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bytes_if;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect an `aerospike` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_aerospike(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 || payload[0] != 2 || !(1..=4).contains(&payload[1]) {
        return None;
    }
    let asver = payload[0];
    let astype = payload[1];
    let sz = u64::from_be_bytes([
        0, 0, payload[2], payload[3], payload[4], payload[5], payload[6], payload[7],
    ]);
    let end = 8usize.checked_add(usize::try_from(sz).ok()?)?;
    let body = payload.get(8..end)?;

    let mut t = String::from("aerospike");
    push_if(&mut t, "asver", asver, 2);
    push_if(&mut t, "astype", astype, 1);
    if astype == 1 {
        let info = core::str::from_utf8(body).ok()?;
        push_str_if(&mut t, "info", info, "version");
    } else {
        push_bytes_if(&mut t, "body", body, &[]);
    }
    Some(sd(
        Protocol::Aerospike,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
