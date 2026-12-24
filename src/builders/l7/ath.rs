//! Apache Tribes Heartbeat Protocol (`ath`) wire payload builder.
//!
//! Standard: Apache Tomcat Tribes Group Communication Membership Multicast (UDP 45564).

use alloc::vec::Vec;
use core::net::IpAddr;

use crate::ast::AthSpec;
use crate::builders::WireContext;

/// Default zero-modifier `ath` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x54, 0x52, 0x49, 0x42, 0x45, 0x53, 0x2d, 0x42, 0x00, 0x00, 0x00, 0x35, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x03, 0xe8, 0x00, 0x00, 0x0f, 0xa0, 0x00, 0x00, 0x0f, 0xa1, 0x04, 0x0a, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x54, 0x52, 0x49,
    0x42, 0x45, 0x53, 0x2d, 0x45,
];

/// Builds an `ath` wire payload from `spec` and `payload_bytes`.
pub fn build_ath_payload(
    _ctx: &WireContext<'_>,
    spec: &AthSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == AthSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let alivetime = spec.alivetime.unwrap_or(1000);
    let memberport = spec.memberport.unwrap_or(4000);
    let secureport = spec.secureport.unwrap_or(4001);
    let host = match spec.hostip {
        Some(IpAddr::V4(v4)) => v4.octets(),
        _ => [10, 0, 0, 1],
    };
    let cmd = spec.commandstr.unwrap_or("").as_bytes();
    let dom = spec.domainstr.unwrap_or("").as_bytes();
    let mut uid = [0x01u8; 16];
    if let Some(ref u) = spec.uniqueid {
        let n = u.len().min(16);
        uid[..n].copy_from_slice(&u[..n]);
    }
    let body_extra = spec.bodyhex.as_deref().unwrap_or(&[]);

    let mut member = Vec::with_capacity(49 + cmd.len() + dom.len() + body_extra.len());
    member.extend_from_slice(&alivetime.to_be_bytes());
    member.extend_from_slice(&memberport.to_be_bytes());
    member.extend_from_slice(&secureport.to_be_bytes());
    member.push(4);
    member.extend_from_slice(&host);
    member.extend_from_slice(&(cmd.len() as u32).to_be_bytes());
    member.extend_from_slice(cmd);
    member.extend_from_slice(&(dom.len() as u32).to_be_bytes());
    member.extend_from_slice(dom);
    member.extend_from_slice(&uid);
    member.extend_from_slice(&(body_extra.len() as u32).to_be_bytes());
    member.extend_from_slice(body_extra);

    let member_len = spec.memberlen.unwrap_or((member.len() + 4) as u32);
    let trailer = if spec.badend {
        b"TRIBES-X"
    } else {
        b"TRIBES-E"
    };

    let mut out = Vec::with_capacity(20 + member.len() + payload_bytes.len());
    out.extend_from_slice(b"TRIBES-B");
    out.extend_from_slice(&member_len.to_be_bytes());
    out.extend_from_slice(&member);
    out.extend_from_slice(trailer);
    out.extend_from_slice(payload_bytes);
    out
}
