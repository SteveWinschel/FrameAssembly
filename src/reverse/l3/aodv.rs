//! Ad hoc On-Demand Distance Vector Routing (AODV) (`aodv`) reverse decompiler.
//!
//! Standard: RFC 3561.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::c_be_u32;
use crate::reverse::{push_hex, push_if, push_ip_if};
use alloc::string::String;
use core::net::Ipv4Addr;

/// Attempts to dissect a `aodv` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_aodv(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 2 {
        return None;
    }
    let msgtype = *payload.first()?;
    let mut tokens = String::from("aodv");
    push_if(&mut tokens, "msgtype", msgtype, 1);
    let consumed = match msgtype {
        2 if payload.len() >= 20 => {
            push_hex(&mut tokens, "flags", u64::from(*payload.get(1)?), 0, 2);
            push_if(&mut tokens, "hopcount", *payload.get(3)?, 0);
            push_ip_if(
                &mut tokens,
                "dstip",
                Ipv4Addr::new(
                    *payload.get(4)?,
                    *payload.get(5)?,
                    *payload.get(6)?,
                    *payload.get(7)?,
                ),
                Ipv4Addr::new(10, 0, 0, 9),
            );
            push_if(&mut tokens, "dstseq", c_be_u32(payload, 8)?, 1);
            push_ip_if(
                &mut tokens,
                "origip",
                Ipv4Addr::new(
                    *payload.get(12)?,
                    *payload.get(13)?,
                    *payload.get(14)?,
                    *payload.get(15)?,
                ),
                Ipv4Addr::new(10, 0, 0, 1),
            );
            push_if(&mut tokens, "lifetime", c_be_u32(payload, 16)?, 3000);
            20usize
        }
        3 if payload.len() >= 12 => {
            push_hex(&mut tokens, "flags", u64::from(*payload.get(1)?), 0, 2);
            push_ip_if(
                &mut tokens,
                "dstip",
                Ipv4Addr::new(
                    *payload.get(4)?,
                    *payload.get(5)?,
                    *payload.get(6)?,
                    *payload.get(7)?,
                ),
                Ipv4Addr::new(10, 0, 0, 9),
            );
            push_if(&mut tokens, "dstseq", c_be_u32(payload, 8)?, 1);
            12usize
        }
        4 => 2usize,
        1 if payload.len() >= 24 => {
            push_hex(&mut tokens, "flags", u64::from(*payload.get(1)?), 0, 2);
            push_if(&mut tokens, "hopcount", *payload.get(3)?, 0);
            push_if(&mut tokens, "rreqid", c_be_u32(payload, 4)?, 1);
            push_ip_if(
                &mut tokens,
                "dstip",
                Ipv4Addr::new(
                    *payload.get(8)?,
                    *payload.get(9)?,
                    *payload.get(10)?,
                    *payload.get(11)?,
                ),
                Ipv4Addr::new(10, 0, 0, 9),
            );
            push_if(&mut tokens, "dstseq", c_be_u32(payload, 12)?, 1);
            push_ip_if(
                &mut tokens,
                "origip",
                Ipv4Addr::new(
                    *payload.get(16)?,
                    *payload.get(17)?,
                    *payload.get(18)?,
                    *payload.get(19)?,
                ),
                Ipv4Addr::new(10, 0, 0, 1),
            );
            push_if(&mut tokens, "origseq", c_be_u32(payload, 20)?, 1);
            24usize
        }
        _ => return None,
    };
    Some(ProtocolDissection {
        protocol: Protocol::Aodv,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
