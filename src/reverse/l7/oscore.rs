//! RFC 8613 OSCORE over CoAP (`oscore`) reverse decompiler.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Dissects CoAP POST messages carrying Option 9 (`OSCORE`).
pub(crate) fn dissect_oscore(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 || payload[0] != 0x40 || payload[1] != 0x02 {
        return None;
    }
    let msgid = c_be_u16(payload, 2)?;
    let opt_hdr = payload[4];
    if (opt_hdr >> 4) != 9 {
        return None;
    }
    let (opt_len, opt_start) = match opt_hdr & 0x0F {
        n @ 0..=12 => (usize::from(n), 5usize),
        13 => (usize::from(*payload.get(5)?) + 13, 6usize),
        _ => return None,
    };
    let opt_end = opt_start.checked_add(opt_len)?;
    let opt9 = payload.get(opt_start..opt_end)?;
    if *payload.get(opt_end)? != 0xFF {
        return None;
    }
    let ct = payload.get(opt_end + 1..)?;
    let flags = *opt9.first()?;
    let h = (flags & 0x10) != 0;
    let piv_len = usize::from(flags & 0x07);
    let piv = opt9.get(1..1 + piv_len)?;
    let mut pos = 1 + piv_len;
    let kidctx = if h {
        let kclen = usize::from(*opt9.get(pos)?);
        pos += 1;
        let s = opt9.get(pos..pos + kclen)?;
        pos += kclen;
        Some(s)
    } else {
        None
    };
    let kid = opt9.get(pos..)?;

    let mut t = String::from("oscore");
    push_bytes_if(&mut t, "piv", piv, crate::builders::l7::oscore::DEFAULT_PIV);
    push_bytes_if(&mut t, "kid", kid, crate::builders::l7::oscore::DEFAULT_KID);
    if let Some(ctx_bytes) = kidctx {
        push_bytes_if(&mut t, "kidctx", ctx_bytes, &[]);
    }
    push_if(&mut t, "msgid", msgid, 2);
    push_bytes_if(
        &mut t,
        "ciphertext",
        ct,
        &crate::builders::l7::oscore::DEFAULT_CIPHERTEXT,
    );
    Some(sd(Protocol::Oscore, t, alloc::vec::Vec::new()))
}
