//! BitTorrent UDP Tracker Protocol (`bttracker`) Layer 7 wire payload builder.
//!
//! Standard: BEP 15 BitTorrent UDP Tracker Protocol.

use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr};

use crate::ast::BttrackerSpec;
use crate::builders::WireContext;

/// Builds a `bttracker` wire payload from `spec` and `payload_bytes`.
pub fn build_bttracker_payload(
    _ctx: &WireContext<'_>,
    spec: &BttrackerSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let action = spec.action.unwrap_or(0);
    let txid = spec.txid.unwrap_or(0x1234_5678);
    let mut out = Vec::with_capacity(98 + payload_bytes.len());
    if action == 1 {
        // BEP 15 announce request (98 bytes).
        out.extend_from_slice(&spec.connid.unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&action.to_be_bytes());
        out.extend_from_slice(&txid.to_be_bytes());
        let mut ih = [0u8; 20];
        if let Some(s) = spec.infohash.as_deref() {
            let n = s.len().min(20);
            ih[..n].copy_from_slice(&s[..n]);
        }
        out.extend_from_slice(&ih);
        let mut pid = [0u8; 20];
        if let Some(s) = spec.peerid.as_deref() {
            let n = s.len().min(20);
            pid[..n].copy_from_slice(&s[..n]);
        }
        out.extend_from_slice(&pid);
        out.extend_from_slice(&spec.downloaded.unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&spec.left.unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&spec.uploaded.unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&spec.event.unwrap_or(0).to_be_bytes());
        let ip = match spec.peerip {
            Some(IpAddr::V4(v4)) => v4.octets(),
            _ => Ipv4Addr::UNSPECIFIED.octets(),
        };
        out.extend_from_slice(&ip);
        out.extend_from_slice(&spec.peerkey.unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&spec.numwant.unwrap_or(-1).to_be_bytes());
        out.extend_from_slice(&spec.peerport.unwrap_or(6881).to_be_bytes());
    } else {
        out.extend_from_slice(&spec.protoid.unwrap_or(0x0000_0417_2710_1980).to_be_bytes());
        out.extend_from_slice(&action.to_be_bytes());
        out.extend_from_slice(&txid.to_be_bytes());
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
