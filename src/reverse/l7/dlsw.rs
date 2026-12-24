//! Data Link SWitching (`dlsw`) reverse decompiler.
//!
//! Standard: RFC 1795 / RFC 2166 (DLSw v1/v2).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_mac_if, sd};

/// Attempts to dissect a `dlsw` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dlsw(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let version = *payload.first()?;
    let hdrlen = *payload.get(1)?;
    if (version != 49 && version != 50) || (hdrlen != 16 && hdrlen != 72) {
        return None;
    }
    let hlen = usize::from(hdrlen);
    if payload.len() < hlen {
        return None;
    }
    let msg_len = usize::from(c_be_u16(payload, 2)?);
    let end = hlen.checked_add(msg_len)?.min(payload.len());

    let remotedlc = c_be_u32(payload, 4)?;
    let remotedlcpid = c_be_u32(payload, 8)?;
    let msgtype = *payload.get(14)?;
    let flowctrl = *payload.get(15)?;

    let mut tokens = String::from("dlsw");
    push_if(&mut tokens, "version", version, 49);
    push_if(&mut tokens, "hdrlen", hdrlen, 72);
    push_if(&mut tokens, "remotedlc", remotedlc, 0);
    push_if(&mut tokens, "remotedlcpid", remotedlcpid, 0);
    push_hex(&mut tokens, "msgtype", u64::from(msgtype), 0, 2);
    push_hex(&mut tokens, "flowctrl", u64::from(flowctrl), 0, 2);

    if hdrlen == 72 {
        let protoid = *payload.get(16)?;
        let hdrnum = *payload.get(17)?;
        let largestframe = *payload.get(20)?;
        let sspflags = *payload.get(21)?;
        let priority = *payload.get(22)? & 0x07;
        let targetmac: [u8; 6] = payload.get(24..30)?.try_into().ok()?;
        let originmac: [u8; 6] = payload.get(30..36)?.try_into().ok()?;
        let originsap = *payload.get(36)?;
        let targetsap = *payload.get(37)?;
        push_if(&mut tokens, "protoid", protoid, 0);
        push_if(&mut tokens, "hdrnum", hdrnum, 0);
        push_if(&mut tokens, "largestframe", largestframe, 0);
        push_hex(&mut tokens, "sspflags", u64::from(sspflags), 0, 2);
        push_if(&mut tokens, "priority", priority, 0);
        push_mac_if(&mut tokens, "targetmac", targetmac, [0u8; 6]);
        push_mac_if(&mut tokens, "originmac", originmac, [0u8; 6]);
        push_hex(&mut tokens, "originsap", u64::from(originsap), 0, 2);
        push_hex(&mut tokens, "targetsap", u64::from(targetsap), 0, 2);
    }

    let residual = if msg_len > 0 {
        payload.get(hlen..end).unwrap_or(&[]).to_vec()
    } else {
        payload.get(hlen..).unwrap_or(&[]).to_vec()
    };
    Some(sd(Protocol::Dlsw, tokens, residual))
}
