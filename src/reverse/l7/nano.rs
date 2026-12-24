//! Nano Cryptocurrency P2P Protocol (`nano`) reverse decompiler.
//!
//! Standard: Nano Node P2P Protocol (TCP/UDP `7075`).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};
use alloc::string::{String, ToString};
use core::net::Ipv6Addr;

/// Formats a Nano message type byte.
fn msgtype_name(val: u8) -> String {
    match val {
        2 => String::from("keepalive"),
        3 => String::from("publish"),
        4 => String::from("confirmreq"),
        5 => String::from("confirmack"),
        6 => String::from("bulkpull"),
        7 => String::from("bulkpush"),
        10 => String::from("nodeidhs"),
        12 => String::from("telemetryreq"),
        13 => String::from("telemetryack"),
        other => other.to_string(),
    }
}

/// Attempts to dissect a `nano` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_nano(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8
        || payload.first() != Some(&b'R')
        || !matches!(payload.get(1), Some(b'A' | b'B' | b'C' | b'X'))
    {
        return None;
    }
    let net = match *payload.get(1)? {
        b'B' => "beta",
        b'A' => "test",
        b'X' => "dev",
        _ => "prod",
    };
    let vermax = *payload.get(2)?;
    let verusing = *payload.get(3)?;
    let vermin = *payload.get(4)?;
    let msgtype = *payload.get(5)?;
    let ext = c_le_u16(payload, 6)?;

    let mut t = String::from("nano");
    push_str_if(&mut t, "network", net, "prod");
    push_if(&mut t, "vermax", vermax, 18);
    push_if(&mut t, "verusing", verusing, 18);
    push_if(&mut t, "vermin", vermin, 18);
    let mt = msgtype_name(msgtype);
    push_str_if(&mut t, "msgtype", &mt, "keepalive");
    push_if(&mut t, "extensions", ext, 0);

    let end = if msgtype == 2 && payload.len() >= 152 {
        let mut ip_b = [0u8; 16];
        ip_b.copy_from_slice(payload.get(8..24)?);
        let ip = Ipv6Addr::from(ip_b);
        if ip != Ipv6Addr::UNSPECIFIED {
            push_str_if(&mut t, "peerip", &ip.to_string(), "::");
        }
        push_if(&mut t, "peerport", c_le_u16(payload, 24)?, 0);
        152
    } else {
        push_bytes_if(&mut t, "data", payload.get(8..)?, &[]);
        payload.len()
    };

    Some(sd(
        Protocol::Nano,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
