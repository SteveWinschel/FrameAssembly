//! IEEE 802.11F Inter-AP Protocol (`iapp`) wire payload builder.
//!
//! Standard: IEEE 802.11F.

use crate::ast::IappSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `iapp` wire payload from `spec` and `payload_bytes`.
pub fn build_iapp_payload(
    _ctx: &WireContext<'_>,
    spec: &IappSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(0);
    let mut cmd = 0u8;
    if spec.announcereq {
        cmd = 0;
    }
    if spec.announceresp {
        cmd = 1;
    }
    if spec.handoverreq {
        cmd = 2;
    }
    if spec.handoverresp {
        cmd = 3;
    }
    if let Some(c) = spec.cmd {
        cmd = c;
    }
    let pduid = spec.pduid.unwrap_or(0);

    let mut body = Vec::with_capacity(20 + payload_bytes.len());
    body.extend_from_slice(&[version, cmd]);
    body.extend_from_slice(&pduid.to_be_bytes());
    let has_opt = spec.stamac.is_some() || spec.bssid.is_some() || spec.pdus.is_some();
    if has_opt {
        if let Some(mac) = spec.stamac {
            body.extend_from_slice(&[0x01, 0x06]);
            body.extend_from_slice(&mac);
        }
        if let Some(mac) = spec.bssid {
            body.extend_from_slice(&[0x02, 0x06]);
            body.extend_from_slice(&mac);
        }
        if let Some(ref pdus) = spec.pdus {
            body.extend_from_slice(pdus);
        }
    } else {
        body.resize(20, 0);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
