//! FOUNDATION Fieldbus HSE (`ff`) reverse decompiler.
//!
//! Standard: FF-588 / IEC 61158-6-5 (High Speed Ethernet).

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l7::ff::DEFAULT_OPTS;
use crate::reverse::carriers::{c_be_u32, c_be_u64, push_bool_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, sd};

/// Attempts to dissect a `ff` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ff(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let version = *payload.first()?;
    let opts = *payload.get(1)?;
    if version == 0 || (opts & 0x10) != 0 {
        return None;
    }
    let declared_len = usize::try_from(c_be_u32(payload, 8)?).ok()?;
    if declared_len < 12 || declared_len > payload.len() {
        return None;
    }

    let proto_confirm = *payload.get(2)?;
    let protoid = proto_confirm >> 2;
    let msgclass = proto_confirm & 0x03;
    let srv_byte = *payload.get(3)?;
    let confirmed = (srv_byte & 0x80) != 0;
    let service = srv_byte & 0x7f;
    let fdaaddr = c_be_u32(payload, 4)?;
    let padlen = opts & 0x07;

    let trailer_len = usize::from((opts & 0x80) != 0) * 4
        + usize::from((opts & 0x40) != 0) * 4
        + usize::from((opts & 0x20) != 0) * 8
        + usize::from((opts & 0x08) != 0) * 4;
    if 12 + usize::from(padlen) + trailer_len > declared_len {
        return None;
    }

    let mut pos = declared_len.checked_sub(trailer_len)?;
    let msgnum = if (opts & 0x80) != 0 {
        let v = c_be_u32(payload, pos)?;
        pos += 4;
        v
    } else {
        1
    };
    let invokeid = if (opts & 0x40) != 0 {
        let v = c_be_u32(payload, pos)?;
        pos += 4;
        v
    } else {
        1
    };
    let timestamp = if (opts & 0x20) != 0 {
        let v = c_be_u64(payload, pos)?;
        pos += 8;
        v
    } else {
        0
    };
    let extctrl = if (opts & 0x08) != 0 {
        c_be_u32(payload, pos)?
    } else {
        0
    };

    let mut expected_opts = DEFAULT_OPTS | padlen;
    if timestamp != 0 {
        expected_opts |= 0x20;
    }
    if extctrl != 0 {
        expected_opts |= 0x08;
    }

    let mut tokens = String::from("ff");
    push_if(&mut tokens, "version", version, 1);
    push_hex(
        &mut tokens,
        "opts",
        u64::from(opts),
        u64::from(expected_opts),
        2,
    );
    push_if(&mut tokens, "protoid", protoid, 3);
    push_if(&mut tokens, "msgclass", msgclass, 0);
    push_bool_if(&mut tokens, "confirmed", confirmed, true);
    push_if(&mut tokens, "service", service, 3);
    push_if(&mut tokens, "fdaaddr", fdaaddr, 1);
    push_if(&mut tokens, "msgnum", msgnum, 1);
    push_if(&mut tokens, "invokeid", invokeid, 1);
    push_if(&mut tokens, "timestamp", timestamp, 0);
    push_if(&mut tokens, "extctrl", extctrl, 0);
    push_if(&mut tokens, "padlen", padlen, 0);

    let residual = payload.get(declared_len..).unwrap_or(&[]).to_vec();
    Some(sd(Protocol::Ff, tokens, residual))
}
