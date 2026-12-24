//! Linux IPVS Connection Sync (`ipvs`) reverse decompiler.
//!
//! Standard: Linux Netfilter IPVS Sync v0/v1.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, push_ip_if};
use alloc::string::String;
use core::net::Ipv4Addr;

/// Attempts to dissect a `ipvs` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ipvs(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let nrconns = *payload.first()?;
    let syncid = *payload.get(1)?;
    let size = usize::from(c_be_u16(payload, 2)?);
    if size < 8 || size > payload.len() {
        return None;
    }
    let version = *payload.get(5)?;
    let mut tokens = String::from("ipvs");
    push_if(&mut tokens, "syncid", syncid, 1);
    push_if(&mut tokens, "version", version, 1);
    let mut pos = 8usize;
    if nrconns >= 1 && size >= 36 {
        push_if(&mut tokens, "nrconns", nrconns, 1);
        push_flag_if(&mut tokens, "v4entry", true);
        let proto = *payload.get(9)?;
        let state = c_be_u16(payload, 10)?;
        let vport = c_be_u16(payload, 14)?;
        let rport = c_be_u16(payload, 16)?;
        let &[c0, c1, c2, c3] = payload.get(24..28)? else {
            return None;
        };
        let &[v0, v1, v2, v3] = payload.get(28..32)? else {
            return None;
        };
        let &[r0, r1, r2, r3] = payload.get(32..36)? else {
            return None;
        };
        push_if(&mut tokens, "proto", proto, 6);
        push_if(&mut tokens, "state", state, 1);
        push_if(&mut tokens, "vport", vport, 80);
        push_if(&mut tokens, "rport", rport, 80);
        push_ip_if(
            &mut tokens,
            "clientip",
            Ipv4Addr::new(c0, c1, c2, c3),
            Ipv4Addr::new(10, 0, 0, 10),
        );
        push_ip_if(
            &mut tokens,
            "vip",
            Ipv4Addr::new(v0, v1, v2, v3),
            Ipv4Addr::new(10, 0, 0, 100),
        );
        push_ip_if(
            &mut tokens,
            "rip",
            Ipv4Addr::new(r0, r1, r2, r3),
            Ipv4Addr::new(10, 0, 0, 20),
        );
        pos = 36;
    } else {
        push_if(&mut tokens, "nrconns", nrconns, 0);
    }
    Some(ProtocolDissection {
        protocol: Protocol::Ipvs,
        tokens,
        residual_payload: payload.get(pos..size)?.to_vec(),
        explicit_transport: None,
    })
}
