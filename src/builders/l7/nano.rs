//! Nano Cryptocurrency P2P Protocol (`nano`) wire payload builder.
//!
//! Standard: Nano Node P2P Protocol (TCP/UDP `7075`).

use crate::ast::NanoSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::net::Ipv6Addr;

/// Maps a Nano network keyword to its second magic byte.
fn network_byte(val: &str) -> u8 {
    match val {
        "beta" => b'B',
        "test" => b'A',
        "dev" => b'X',
        _ => b'C',
    }
}

/// Parses a Nano message type keyword or numeric byte.
fn parse_msgtype(val: &str) -> u8 {
    match val {
        "keepalive" => 2,
        "publish" => 3,
        "confirmreq" => 4,
        "confirmack" => 5,
        "bulkpull" => 6,
        "bulkpush" => 7,
        "nodeidhs" => 10,
        "telemetryreq" => 12,
        "telemetryack" => 13,
        other => other.parse::<u8>().unwrap_or(2),
    }
}

/// Builds a `nano` wire payload from `spec` and `payload_bytes`.
pub fn build_nano_payload(
    _ctx: &WireContext<'_>,
    spec: &NanoSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let net = network_byte(spec.network.unwrap_or("prod"));
    let vermax = spec.vermax.unwrap_or(18);
    let verusing = spec.verusing.unwrap_or(18);
    let vermin = spec.vermin.unwrap_or(18);
    let msgtype = spec.msgtype.map_or(2, parse_msgtype);
    let ext = spec.extensions.unwrap_or(0);
    let data = spec.data.as_deref().unwrap_or(&[]);

    let mut out = Vec::with_capacity(152 + data.len() + payload_bytes.len());
    out.push(b'R');
    out.push(net);
    out.push(vermax);
    out.push(verusing);
    out.push(vermin);
    out.push(msgtype);
    out.extend_from_slice(&ext.to_le_bytes());

    if msgtype == 2 && data.is_empty() {
        let peercount = usize::from(spec.peercount.unwrap_or(8).max(8));
        let ip = spec
            .peerip
            .and_then(|s| s.parse::<Ipv6Addr>().ok())
            .unwrap_or(Ipv6Addr::UNSPECIFIED)
            .octets();
        let port = spec.peerport.unwrap_or(0).to_le_bytes();
        out.extend_from_slice(&ip);
        out.extend_from_slice(&port);
        for _ in 1..peercount {
            out.extend_from_slice(&[0u8; 18]);
        }
    } else {
        out.extend_from_slice(data);
    }
    out.extend_from_slice(payload_bytes);
    out
}
