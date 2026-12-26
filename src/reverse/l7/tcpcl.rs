//! DTN TCP Convergence Layer (TCPCL v3/v4) (`tcpcl`) reverse decompiler.
//!
//! Standard: RFC 7242 (TCPCL v3) / RFC 9174 (TCPCL v4).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_str_if};

/// Attempts to dissect a `tcpcl` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tcpcl(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 6 {
        return None;
    }
    let mb = payload.get(..4)?;
    if !mb.iter().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    let magic = core::str::from_utf8(mb).ok()?;
    let version = *payload.get(4)?;
    let flags = *payload.get(5)?;
    if magic != "dtn!" && !matches!(version, 3 | 4) {
        return None;
    }

    let mut tokens = String::from("tcpcl");
    push_str_if(&mut tokens, "magic", magic, "dtn!");
    push_if(&mut tokens, "version", version, 4);
    push_hex(&mut tokens, "flags", u64::from(flags), 0, 2);

    let mut pos = 6usize;
    if version == 3 && payload.len() >= 9 {
        let keepalive = c_be_u16(payload, 6)?;
        let elen = usize::from(*payload.get(8)?);
        if let Some(eb) = payload.get(9..9usize.checked_add(elen)?)
            && let Ok(eid) = core::str::from_utf8(eb)
        {
            if keepalive != 0 || !eid.is_empty() {
                let _ = write!(tokens, " keepalive {keepalive}");
            }
            push_str_if(&mut tokens, "eid", eid, "");
            pos = 9usize.checked_add(elen)?;
        }
    }
    if let Some(rest) = payload.get(pos..)
        && !rest.is_empty()
    {
        let pkttype = *rest.first()?;
        let data = rest.get(1..)?;
        if pkttype != 0 || data.is_empty() {
            let _ = write!(tokens, " pkttype {pkttype}");
        }
        push_bytes_if(&mut tokens, "data", data, &[]);
    }

    Some(ProtocolDissection {
        protocol: Protocol::Tcpcl,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
