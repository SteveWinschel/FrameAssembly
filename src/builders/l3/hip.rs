//! Host Identity Protocol v2 (HIP) (`hip`) wire builder.
//!
//! Standard: RFC 7401 / RFC 5770 (UDP 10500).

use crate::ast::HipSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Default zero-modifier `hip` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x3b, 0x04, 0x01, 0x20, 0x6e, 0xe0, 0x00, 0x00, 0x20, 0x01, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x20, 0x01, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
];

/// Builds a `hip` wire payload from `spec` and `payload_bytes`.
pub fn build_hip_payload(ctx: &WireContext<'_>, spec: &HipSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let nexthdr = spec.nexthdr.unwrap_or(59);
    let hdrlen = spec.hdrlen.unwrap_or(4);
    let mut pkttype = spec.pkttype.unwrap_or(1);
    if spec.i1 == Some(true) {
        pkttype = 1;
    }
    if spec.r1 == Some(true) {
        pkttype = 2;
    }
    if spec.i2 == Some(true) {
        pkttype = 3;
    }
    if spec.r2 == Some(true) {
        pkttype = 4;
    }
    if spec.update == Some(true) {
        pkttype = 16;
    }
    if spec.notify == Some(true) {
        pkttype = 17;
    }
    let ver = spec.version.unwrap_or(2) & 0x0F;
    let controls = spec.controls.unwrap_or(0);
    let mut body = Vec::with_capacity(40 + payload_bytes.len());
    body.push(nexthdr);
    body.push(hdrlen);
    body.push(pkttype);
    body.push(ver << 4);
    body.extend_from_slice(&[0, 0]);
    body.extend_from_slice(&controls.to_be_bytes());
    if let Some(sh) = spec.senderhit.as_deref() {
        for i in 0..16 {
            body.push(sh.get(i).copied().unwrap_or(0));
        }
    } else {
        body.extend_from_slice(&DEFAULT_BODY[8..24]);
    }
    if let Some(rh) = spec.receiverhit.as_deref() {
        for i in 0..16 {
            body.push(rh.get(i).copied().unwrap_or(0));
        }
    } else {
        body.extend_from_slice(&DEFAULT_BODY[24..40]);
    }
    let total_len = body.len() + payload_bytes.len();
    let csum = spec.checksum.unwrap_or_else(|| {
        let mut ph = Vec::with_capacity(40 + total_len);
        match (ctx.src_ip, ctx.dst_ip) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                ph.extend_from_slice(&s.octets());
                ph.extend_from_slice(&d.octets());
                ph.push(0);
                ph.push(139);
                ph.extend_from_slice(&(total_len as u16).to_be_bytes());
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                ph.extend_from_slice(&s.octets());
                ph.extend_from_slice(&d.octets());
                ph.extend_from_slice(&(total_len as u32).to_be_bytes());
                ph.extend_from_slice(&[0, 0, 0, 139]);
            }
            _ => {}
        }
        ph.extend_from_slice(&body);
        ph.extend_from_slice(payload_bytes);
        crate::builders::carriers::internet_checksum(&ph)
    });
    body[4..6].copy_from_slice(&csum.to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
