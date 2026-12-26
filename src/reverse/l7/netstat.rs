//! Network Status (NETSTAT) (`netstat`) reverse decompiler.
//!
//! Standard: RFC 866 / IANA Service Port 15 (<https://www.iana.org/assignments/service-names-port-numbers/>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::l7::is_printable_ascii_str;
use crate::reverse::{ProtocolDissection, push_str_if, sd};

/// Attempts to dissect a `netstat` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_netstat(payload: &[u8]) -> Option<ProtocolDissection> {
    let crlf = payload
        .windows(2)
        .position(|w| w == b"\r\n")
        .or_else(|| payload.iter().position(|&b| b == b'\n'))?;
    let sep_len = if payload.get(crlf..crlf.saturating_add(2)) == Some(b"\r\n") {
        2usize
    } else {
        1usize
    };
    let line = is_printable_ascii_str(payload.get(..crlf)?)?;
    let rest_start = crlf.checked_add(sep_len)?;
    let rest = payload.get(rest_start..)?;
    let mut parts = line.split(' ');
    if let (Some(proto), Some("0"), Some("0"), Some(local), Some(remote), Some(state), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) && matches!(proto, "tcp" | "udp" | "raw")
    {
        let mut t = String::from("netstat");
        push_str_if(&mut t, "proto", proto, "tcp");
        push_str_if(&mut t, "localaddr", local, "10.0.0.2:80");
        push_str_if(&mut t, "remoteaddr", remote, "10.0.0.1:49152");
        push_str_if(&mut t, "state", state, "ESTABLISHED");
        return Some(sd(Protocol::Netstat, t, rest.to_vec()));
    }
    let full = core::str::from_utf8(payload).ok()?;
    let trimmed = full.strip_suffix("\r\n").unwrap_or(full);
    if !trimmed.is_empty()
        && trimmed
            .bytes()
            .all(|b| b == b'\r' || b == b'\n' || (0x20..=0x7E).contains(&b))
    {
        let mut t = String::from("netstat");
        push_str_if(&mut t, "response", trimmed, "");
        return Some(sd(Protocol::Netstat, t, Vec::new()));
    }
    None
}
