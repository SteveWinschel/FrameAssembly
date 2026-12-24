//! Device Level Ring (`dlr`) reverse decompiler.
//!
//! Standard: ODVA CIP Volume 2 (EtherNet/IP DLR, EtherType `0x80E1`).

use alloc::string::String;
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::builders::l2::dlr::{DEFAULT_INTERVAL, DEFAULT_SOURCE_IP, DEFAULT_TIMEOUT};
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bool_if};
use crate::reverse::{ProtocolDissection, push_if, push_ip_if, sd};

/// Attempts to dissect a `dlr` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dlr(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let subtype = *payload.first()?;
    let version = *payload.get(1)?;
    let frametype = *payload.get(2)?;
    let dlrport = *payload.get(3)?;
    let ip_octets: [u8; 4] = payload.get(4..8)?.try_into().ok()?;
    let sourceip = Ipv4Addr::from(ip_octets);
    let seqid = c_be_u32(payload, 8)?;

    let mut tokens = String::from("dlr");
    push_if(&mut tokens, "subtype", subtype, 2);
    push_if(&mut tokens, "version", version, 1);
    push_if(&mut tokens, "frametype", frametype, 1);
    push_if(&mut tokens, "dlrport", dlrport, 1);
    push_ip_if(
        &mut tokens,
        "sourceip",
        sourceip,
        Ipv4Addr::from(DEFAULT_SOURCE_IP),
    );
    push_if(&mut tokens, "seqid", seqid, 1);

    match frametype {
        1 | 8 => {
            if let Some(&ringstate) = payload.get(12) {
                push_if(&mut tokens, "ringstate", ringstate, 1);
            }
            if let Some(&precedence) = payload.get(13) {
                push_if(&mut tokens, "precedence", precedence, 0);
            }
            if let Some(interval) = c_be_u32(payload, 14) {
                push_if(&mut tokens, "interval", interval, DEFAULT_INTERVAL);
            }
            if let Some(timeout) = c_be_u32(payload, 18) {
                push_if(&mut tokens, "timeout", timeout, DEFAULT_TIMEOUT);
            }
        }
        4 => {
            if let Some(&link_status) = payload.get(12) {
                push_bool_if(&mut tokens, "port1active", (link_status & 0x01) != 0, true);
                push_bool_if(&mut tokens, "port2active", (link_status & 0x02) != 0, true);
            }
        }
        6 => {
            if let Some(&ringstate) = payload.get(12) {
                push_if(&mut tokens, "ringstate", ringstate, 1);
            }
        }
        7 => {
            if let Some(numnodes) = c_be_u16(payload, 12) {
                push_if(&mut tokens, "numnodes", numnodes, 0);
            }
        }
        _ => {}
    }

    let residual = payload.get(42..).unwrap_or(&[]).to_vec();
    Some(sd(Protocol::Dlr, tokens, residual))
}
