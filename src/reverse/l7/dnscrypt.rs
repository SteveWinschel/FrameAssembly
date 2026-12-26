//! DNSCrypt v2 Protocol (`dnscrypt`) reverse decompiler.
//!
//! Standard: DNSCrypt v2 Specification (<https://dnscrypt.info/protocol/>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `dnscrypt` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dnscrypt(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 52 {
        return None;
    }
    let magic = payload.get(0..8)?;
    let clientpk = payload.get(8..40)?;
    let nonce = payload.get(40..52)?;
    let rest = payload.get(52..)?;

    let (boxdata, cert_meta) = if rest.len() >= 10
        && let Some(tag_off) = rest.len().checked_sub(10)
        && let Some(tag_end) = tag_off.checked_add(4)
        && let Some(ser_off) = tag_off.checked_add(6)
        && rest.get(tag_off..tag_end) == Some(b"DNC2")
        && let Some(esv) = c_be_u16(rest, tag_end)
        && let Some(ser) = c_be_u32(rest, ser_off)
        && (1..=2).contains(&esv)
    {
        (rest.get(..tag_off)?, Some((esv, ser)))
    } else {
        (rest, None)
    };

    let mut t = String::from("dnscrypt");
    push_bytes_if(
        &mut t,
        "magic",
        magic,
        crate::builders::l7::dnscrypt::DEFAULT_MAGIC,
    );
    push_bytes_if(
        &mut t,
        "clientpk",
        clientpk,
        crate::builders::l7::dnscrypt::DEFAULT_CLIENTPK,
    );
    push_bytes_if(
        &mut t,
        "nonce",
        nonce,
        crate::builders::l7::dnscrypt::DEFAULT_NONCE,
    );
    push_bytes_if(
        &mut t,
        "boxdata",
        boxdata,
        crate::builders::l7::dnscrypt::DEFAULT_BOX,
    );
    if let Some((esversion, serialno)) = cert_meta {
        push_if(&mut t, "esversion", esversion, 1);
        push_if(&mut t, "serialno", serialno, 0);
    }
    Some(sd(Protocol::Dnscrypt, t, Vec::new()))
}
