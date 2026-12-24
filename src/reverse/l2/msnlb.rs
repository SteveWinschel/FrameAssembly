//! Microsoft Network Load Balancing (NLB) Heartbeat (`msnlb`) reverse decompiler.
//!
//! Standard: Microsoft NLB Cluster Heartbeat (`EtherType = 0x886F`).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u16, c_le_u32};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};
use alloc::string::{String, ToString};
use core::net::Ipv4Addr;

/// Attempts to dissect an `msnlb` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_msnlb(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 1496 || payload.get(0..4) != Some(&[0xBF, 0x01, 0xDE, 0xC0]) {
        return None;
    }

    let signature = c_le_u32(payload, 0)?;
    let version = c_le_u32(payload, 4)?;
    let hostid = c_le_u32(payload, 8)?;
    let c: [u8; 4] = payload.get(12..16)?.try_into().ok()?;
    let h: [u8; 4] = payload.get(16..20)?.try_into().ok()?;
    let clusterip = Ipv4Addr::from(c).to_string();
    let hostip = Ipv4Addr::from(h).to_string();
    let myhostid = c_le_u16(payload, 20)?;
    let defaulthostid = c_le_u16(payload, 22)?;
    let convstate = c_le_u16(payload, 24)?;
    let portrules = c_le_u16(payload, 26)?;
    let hostcode = c_le_u32(payload, 28)?;

    let mut t = String::from("msnlb");
    push_if(&mut t, "signature", signature, 3_235_774_911);
    push_if(&mut t, "version", version, 2);
    push_if(&mut t, "hostid", hostid, 1);
    push_str_if(&mut t, "clusterip", &clusterip, "10.0.0.2");
    push_str_if(&mut t, "hostip", &hostip, "10.0.0.2");
    push_if(&mut t, "myhostid", myhostid, 0);
    push_if(&mut t, "defaulthostid", defaulthostid, 0);
    push_if(&mut t, "convstate", convstate, 0);
    push_if(&mut t, "portrules", portrules, 0);
    push_if(&mut t, "hostcode", hostcode, 0);

    Some(sd(
        Protocol::Msnlb,
        t,
        payload.get(1496..).unwrap_or(&[]).to_vec(),
    ))
}
