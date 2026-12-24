//! GTP' (GTP Prime) Charging (`gtpprime`) wire payload builder.
//!
//! Standard: 3GPP TS 32.295.

use crate::ast::GtpprimeSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Builds a `gtpprime` wire payload from `spec` and `payload_bytes`.
pub fn build_gtpprime_payload(
    _ctx: &WireContext<'_>,
    spec: &GtpprimeSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut flags = spec.flags.unwrap_or(0x4E);
    if let Some(v) = spec.version {
        flags = (flags & 0x1F) | ((v & 0x07) << 5);
    }
    flags &= !0x10;
    let mut msgtype = 1u8;
    if spec.echorequest {
        msgtype = 1;
    }
    if spec.echoreply {
        msgtype = 2;
    }
    if spec.versionnotsup {
        msgtype = 3;
    }
    if spec.nodealive {
        msgtype = 4;
    }
    if spec.nodealiveresp {
        msgtype = 5;
    }
    if spec.redirectreq {
        msgtype = 6;
    }
    if spec.redirectresp {
        msgtype = 7;
    }
    if spec.datarecordreq {
        msgtype = 240;
    }
    if spec.datarecordresp {
        msgtype = 241;
    }
    if let Some(m) = spec.msgtype {
        msgtype = m;
    }
    let seqnum = spec.seqnum.unwrap_or(1);

    let mut body = Vec::with_capacity(16 + payload_bytes.len());
    body.extend_from_slice(&[flags, msgtype, 0, 0]);
    body.extend_from_slice(&seqnum.to_be_bytes());
    if let Some(cause) = spec.cause {
        body.extend_from_slice(&[1, cause]);
    }
    if let Some(IpAddr::V4(ip)) = spec.nodeaddr {
        body.extend_from_slice(&[133, 0, 4]);
        body.extend_from_slice(&ip.octets());
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    let plen = (body.len() - 6).min(usize::from(u16::MAX)) as u16;
    body[2..4].copy_from_slice(&plen.to_be_bytes());
    body
}
