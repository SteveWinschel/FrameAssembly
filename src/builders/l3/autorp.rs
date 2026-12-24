//! Cisco PIM Auto-RP (`autorp`) wire builder.
//!
//! Standard: Cisco Auto-RP (IANA UDP 496 pim-rp-disc).

use crate::ast::AutorpSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr};

/// Builds a `autorp` wire payload from `spec` and `payload_bytes`.
pub fn build_autorp_payload(
    _ctx: &WireContext<'_>,
    spec: &AutorpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let ver = spec.version.unwrap_or(1) & 0x0F;
    let mut msgtype = spec.msgtype.unwrap_or(2) & 0x0F;
    if spec.announce == Some(true) {
        msgtype = 1;
    }
    if spec.discovery == Some(true) {
        msgtype = 2;
    }
    let rpcount = spec.rpcount.unwrap_or(1);
    let holdtime = spec.holdtime.unwrap_or(180);
    let rp = match spec.rpaddr {
        Some(IpAddr::V4(v4)) => v4,
        _ => Ipv4Addr::new(10, 0, 0, 2),
    };
    let pimver = spec.pimver.unwrap_or(1) & 0x03;
    let negative = spec.negative.unwrap_or(false);
    let plen = spec.prefixlen.unwrap_or(4);
    let grp = match spec.groupaddr {
        Some(IpAddr::V4(v4)) => v4,
        _ => Ipv4Addr::new(224, 0, 0, 0),
    };
    let mut body = Vec::with_capacity(19 + payload_bytes.len());
    body.push((ver << 4) | msgtype);
    body.push(rpcount);
    body.extend_from_slice(&holdtime.to_be_bytes());
    body.extend_from_slice(&[0, 0, 0, 0]);
    body.extend_from_slice(&rp.octets());
    body.push(pimver);
    body.push(u8::from(negative));
    body.push(plen);
    body.extend_from_slice(&grp.octets());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
