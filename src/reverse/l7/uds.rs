//! ISO 14229-1 UDS over DoIP (`uds`) reverse decompiler.

use alloc::string::String;

use crate::ast::{Protocol, TransportProto};
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd_tp};

/// Dissects DoIP v2 (`0x02FD`, payload type `0x8001`) diagnostic frames strictly before `doip`.
pub(crate) fn dissect_uds(transport: TransportProto, payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 14
        || payload[0] != 0x02
        || payload[1] != 0xFD
        || c_be_u16(payload, 2)? != 0x8001
    {
        return None;
    }
    let doip_len = usize::try_from(c_be_u32(payload, 4)?).ok()?;
    if doip_len < 6 {
        return None;
    }
    let end = 8usize.checked_add(doip_len)?;
    let sa = c_be_u16(payload, 8)?;
    let ta = c_be_u16(payload, 10)?;
    let sid = *payload.get(12)?;
    let subfunc = *payload.get(13)?;
    // Preserve DoIP TesterPresent (`0x3E 0x00` with no trailing data) as `doip diagnostic`.
    if doip_len == 6 && sid == 0x3E && subfunc == 0x00 {
        return None;
    }
    let data = payload.get(14..end)?;
    let mut t = String::from("uds");
    push_if(&mut t, "sid", sid, 0x10);
    push_if(&mut t, "subfunc", subfunc, 0x01);
    push_if(&mut t, "sa", sa, 0x0E80);
    push_if(&mut t, "ta", ta, 0x0001);
    push_bytes_if(&mut t, "data", data, &[]);
    let tp = (transport == TransportProto::Udp).then_some(TransportProto::Udp);
    Some(sd_tp(
        Protocol::Uds,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
        tp,
    ))
}
