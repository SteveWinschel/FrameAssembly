//! WiMAX ASN Control Plane (`wimaxasncp`) reverse decompiler.
//!
//! Standard: WiMAX Forum NWG Stage 3.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, push_mac_if};
use alloc::string::String;
use alloc::vec::Vec;

/// Attempts to dissect a `wimaxasncp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_wimaxasncp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 20 {
        return None;
    }
    let version = *payload.first()?;
    let flags = *payload.get(1)?;
    let functype = *payload.get(2)?;
    let b3 = *payload.get(3)?;
    let opid = b3 >> 5;
    let msgtype = b3 & 0x1F;
    let total = usize::from(c_be_u16(payload, 4)?);
    if total < 20 || total > payload.len() {
        return None;
    }
    let &[m0, m1, m2, m3, m4, m5] = payload.get(6..12)? else {
        return None;
    };
    let msid = [m0, m1, m2, m3, m4, m5];
    let tid = c_be_u16(payload, 12)?;

    let mut tokens = String::from("wimaxasncp");
    push_if(&mut tokens, "version", version, 1);
    push_if(&mut tokens, "flags", flags, 0);
    push_if(&mut tokens, "functype", functype, 1);
    match opid {
        1 => {}
        2 => push_flag_if(&mut tokens, "resp", true),
        other => push_if(&mut tokens, "opid", other, 1),
    }
    push_if(&mut tokens, "msgtype", msgtype, 1);
    push_mac_if(&mut tokens, "msid", msid, [0, 0, 0, 0, 0, 1]);
    push_if(&mut tokens, "tid", tid, 0);
    push_bytes_if(&mut tokens, "tlvs", payload.get(20..total)?, &[]);

    Some(ProtocolDissection {
        protocol: Protocol::Wimaxasncp,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
