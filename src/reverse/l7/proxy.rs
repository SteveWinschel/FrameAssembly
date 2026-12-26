//! HAProxy PROXY Protocol (v1/v2) (`proxy`) reverse decompiler.
//!
//! Standard: HAProxy PROXY Protocol Specification v1 & v2 (haproxy.org/download/2.8/doc/proxy-protocol.txt).

use alloc::string::String;
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::builders::l7::proxy::{DEFAULT_DST_IP, DEFAULT_SRC_IP, PROXY_V2_SIG};
use crate::reverse::carriers::c_be_u16;
use crate::reverse::l7::is_printable_ascii_str;
use crate::reverse::{ProtocolDissection, push_if, push_ip_if, sd};

/// Attempts to dissect a `proxy` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_proxy(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.starts_with(&PROXY_V2_SIG) && payload.len() >= 16 {
        let vc = *payload.get(12)?;
        if (vc >> 4) != 2 {
            return None;
        }
        let command = vc & 0x0F;
        let fp = *payload.get(13)?;
        let family = (fp >> 4) & 0x0F;
        let proto = fp & 0x0F;
        let addr_len = usize::from(c_be_u16(payload, 14)?);
        let end = 16usize.checked_add(addr_len)?;
        if payload.len() < end {
            return None;
        }
        let mut t = String::from("proxy");
        push_if(&mut t, "command", command, 1);
        push_if(&mut t, "family", family, 1);
        push_if(&mut t, "proto", proto, 1);
        if addr_len == 12 {
            let src_b: [u8; 4] = payload.get(16..20)?.try_into().ok()?;
            let dst_b: [u8; 4] = payload.get(20..24)?.try_into().ok()?;
            let srcport = c_be_u16(payload, 24)?;
            let dstport = c_be_u16(payload, 26)?;
            push_ip_if(&mut t, "srcip", Ipv4Addr::from(src_b), DEFAULT_SRC_IP);
            push_ip_if(&mut t, "dstip", Ipv4Addr::from(dst_b), DEFAULT_DST_IP);
            push_if(&mut t, "srcportnum", srcport, 12345);
            push_if(&mut t, "dstportnum", dstport, 80);
        }
        return Some(sd(Protocol::Proxy, t, payload.get(end..)?.to_vec()));
    }
    if payload.starts_with(b"PROXY ") {
        let end = payload.windows(2).position(|w| w == b"\r\n")?;
        let line = is_printable_ascii_str(payload.get(..end)?)?;
        let rest = payload.get(end.checked_add(2)?..)?;
        let mut t = String::from("proxy version 1");
        if line == "PROXY UNKNOWN" {
            push_if(&mut t, "family", 0u8, 1);
            return Some(sd(Protocol::Proxy, t, rest.to_vec()));
        }
        let mut parts = line.split(' ');
        let _ = parts.next()?;
        let label = parts.next()?;
        let proto = match label {
            "TCP4" => 1u8,
            "UDP4" => 2u8,
            _ => return None,
        };
        let srcip: Ipv4Addr = parts.next()?.parse().ok()?;
        let dstip: Ipv4Addr = parts.next()?.parse().ok()?;
        let srcport: u16 = parts.next()?.parse().ok()?;
        let dstport: u16 = parts.next()?.parse().ok()?;
        push_if(&mut t, "proto", proto, 1);
        push_ip_if(&mut t, "srcip", srcip, DEFAULT_SRC_IP);
        push_ip_if(&mut t, "dstip", dstip, DEFAULT_DST_IP);
        push_if(&mut t, "srcportnum", srcport, 12345);
        push_if(&mut t, "dstportnum", dstport, 80);
        return Some(sd(Protocol::Proxy, t, rest.to_vec()));
    }
    None
}
