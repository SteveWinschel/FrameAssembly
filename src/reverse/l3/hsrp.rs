//! Hot Standby Router Protocol (HSRP, RFC 2281) Layer 3 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for Cisco Hot Standby Router
//! Protocol (`hsrp`, RFC 2281) messages carried over UDP ports `1985` (IPv4) and `2029` (IPv6).
//! It decodes the standby `group`, router `priority`, HSRP `state`, `hellotime`, `holdtime`,
//! cleartext `auth` string, and IPv4 or IPv6 virtual IP (`vip`) into canonical `.frasm` tokens.

use alloc::string::String;
use core::fmt::Write as _;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::ast::Protocol;
use crate::reverse::{
    ProtocolDissection, escape_frasm_string, ipv4_at, ipv6_at, push_if, sd, src_v4_or,
};

/// Decompiles an RFC 2281 `hsrp` UDP payload (ports `1985` / `2029`) into a [`ProtocolDissection`].
pub(crate) fn dissect_hsrp(bytes: &[u8], src_ip: Option<IpAddr>) -> Option<ProtocolDissection> {
    if bytes.len() < 20 {
        return None;
    }
    let mut tokens = String::from("hsrp");
    push_if(&mut tokens, "group", bytes[6], 1);
    push_if(&mut tokens, "priority", u16::from(bytes[5]), 100);
    push_if(&mut tokens, "state", bytes[2], 16);
    push_if(&mut tokens, "hellotime", bytes[3], 3);
    push_if(&mut tokens, "holdtime", u16::from(bytes[4]), 10);
    let auth_bytes = &bytes[8..16];
    let auth_trimmed = auth_bytes
        .iter()
        .position(|&byte| byte == 0)
        .map_or(auth_bytes, |idx| &auth_bytes[..idx]);
    if let Ok(auth_text) = core::str::from_utf8(auth_trimmed)
        && auth_text != "cisco"
    {
        let _ = write!(tokens, " auth \"{}\"", escape_frasm_string(auth_text));
    }
    let residual = if bytes[0] == 2 && bytes.len() >= 32 {
        let default_vip = match src_ip {
            Some(IpAddr::V6(v6)) => v6,
            _ => Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
        };
        push_if(&mut tokens, "vip", ipv6_at(bytes, 16), default_vip);
        bytes[32..].to_vec()
    } else {
        push_if(
            &mut tokens,
            "vip",
            ipv4_at(bytes, 16),
            src_v4_or(src_ip, Ipv4Addr::new(192, 168, 1, 1)),
        );
        bytes[20..].to_vec()
    };
    Some(sd(Protocol::Hsrp, tokens, residual))
}
