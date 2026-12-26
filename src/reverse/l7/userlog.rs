//! H3C/Huawei UserLog Telemetry (`userlog`) reverse decompiler.
//!
//! Standard: H3C/Huawei UserLog binary NAT/flow export (Wireshark packet-userlog.c).

use alloc::string::String;
use alloc::vec::Vec;
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_ip_if};

/// Default 67-byte zero entry tail preserved in `DEFAULT_BODY`.
const DEFAULT_DATA: &[u8] = &[0u8; 67];

/// Attempts to dissect a `userlog` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_userlog(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 19 || payload.get(4..6)? != [0x00, 0x08] {
        return None;
    }
    let version = *payload.first()?;
    let logtype = *payload.get(1)?;
    if !matches!(version, 1 | 3) || !(1..=4).contains(&logtype) {
        return None;
    }
    let count = c_be_u16(payload, 2)?;
    let timestamp = c_be_u32(payload, 6)?;
    let proto = *payload.get(10)?;
    let srcip = Ipv4Addr::new(
        *payload.get(11)?,
        *payload.get(12)?,
        *payload.get(13)?,
        *payload.get(14)?,
    );
    let dstip = Ipv4Addr::new(
        *payload.get(15)?,
        *payload.get(16)?,
        *payload.get(17)?,
        *payload.get(18)?,
    );
    let data = payload.get(19..)?;

    let mut tokens = String::from("userlog");
    push_if(&mut tokens, "version", version, 1);
    push_if(&mut tokens, "logtype", logtype, 1);
    push_if(&mut tokens, "count", count, 1);
    push_if(&mut tokens, "timestamp", timestamp, 0);
    push_if(&mut tokens, "proto", proto, 0);
    push_ip_if(&mut tokens, "srcip", srcip, Ipv4Addr::UNSPECIFIED);
    push_ip_if(&mut tokens, "dstip", dstip, Ipv4Addr::UNSPECIFIED);
    push_bytes_if(&mut tokens, "data", data, DEFAULT_DATA);

    Some(ProtocolDissection {
        protocol: Protocol::Userlog,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
