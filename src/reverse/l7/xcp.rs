//! ASAM MCD-1 XCP on Ethernet v1.4 (`xcp`) reverse decompiler.

use alloc::string::String;

use crate::ast::{Protocol, TransportProto};
use crate::reverse::carriers::{c_le_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd_tp};

/// Dissects XCP on Ethernet packets guarded by `len == payload.len() - 4 && cmd >= 0xC0`.
pub(crate) fn dissect_xcp(transport: TransportProto, payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 6 {
        return None;
    }
    let xcp_len = usize::from(c_le_u16(payload, 0)?);
    if xcp_len < 2 || 4usize.checked_add(xcp_len)? != payload.len() {
        return None;
    }
    let cmd = payload[4];
    if cmd < 0xC0 {
        return None;
    }
    let counter = c_le_u16(payload, 2)?;
    let mode = payload[5];
    let data = payload.get(6..)?;
    let mut t = String::from("xcp");
    push_if(&mut t, "counter", counter, 0);
    push_if(&mut t, "cmd", cmd, 0xFF);
    push_if(&mut t, "mode", mode, 0);
    push_bytes_if(&mut t, "data", data, &[]);
    let tp = (transport == TransportProto::Tcp).then_some(TransportProto::Tcp);
    Some(sd_tp(Protocol::Xcp, t, alloc::vec::Vec::new(), tp))
}
