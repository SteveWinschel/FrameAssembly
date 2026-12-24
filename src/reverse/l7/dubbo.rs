//! Apache Dubbo Binary RPC (`dubbo`) reverse decompiler.
//!
//! Standard: Apache Dubbo Protocol Spec (<https://dubbo.apache.org/en/overview/mannual/java-sdk/reference-manual/protocol/dubbo/overview/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, c_be_u64, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `dubbo` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dubbo(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 || payload[0] != 0xDA || payload[1] != 0xBB {
        return None;
    }
    let flags = payload[2];
    let status = payload[3];
    let reqid = c_be_u64(payload, 4)?;
    let blen = usize::try_from(c_be_u32(payload, 12)?).ok()?;
    let end = 16usize.checked_add(blen)?;
    let body = payload.get(16..end)?;

    let mut t = String::from("dubbo");
    push_bool_if(&mut t, "reqflag", (flags & 0x80) != 0, true);
    push_bool_if(&mut t, "twoway", (flags & 0x40) != 0, true);
    push_bool_if(&mut t, "evflag", (flags & 0x20) != 0, false);
    push_if(&mut t, "serialid", flags & 0x1F, 2);
    push_if(&mut t, "status", status, 0);
    push_if(&mut t, "reqid", reqid, 1);
    push_bytes_if(
        &mut t,
        "body",
        body,
        crate::builders::l7::dubbo::DEFAULT_RPC_BODY,
    );
    Some(sd(
        Protocol::Dubbo,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
