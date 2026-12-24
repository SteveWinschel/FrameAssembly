//! Quagga / FRRouting Zebra Protocol (ZAPI) (`zebra`) wire payload builder.
//!
//! Standard: Quagga / FRRouting ZAPI IPC Wire Protocol (TCP 2600).

use alloc::vec::Vec;
use core::net::IpAddr;

use crate::ast::ZebraSpec;
use crate::builders::WireContext;

/// Default zero-modifier `zebra` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x00, 0x06, 0xff, 0x02, 0x00, 0x01];

/// Builds a `zebra` wire payload from `spec` and `payload_bytes`.
pub fn build_zebra_payload(
    _ctx: &WireContext<'_>,
    spec: &ZebraSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == ZebraSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let ver = spec.zapiver.unwrap_or(2);
    let marker = spec
        .zapimarker
        .unwrap_or(if ver == 0 { 0xfe } else { 0xff });
    let cmd = spec.zapicmd.unwrap_or(1);

    let mut hdr = Vec::with_capacity(8);
    hdr.extend_from_slice(&[0, 0]);
    hdr.push(marker);
    if ver == 0 {
        hdr.push(cmd as u8);
    } else if ver >= 3 {
        hdr.push(ver);
        hdr.extend_from_slice(&spec.vrfid.unwrap_or(0).to_be_bytes());
        hdr.extend_from_slice(&cmd.to_be_bytes());
    } else {
        hdr.push(ver);
        hdr.extend_from_slice(&cmd.to_be_bytes());
    }

    let has_route = spec.routetype.is_some()
        || spec.routeflags.is_some()
        || spec.prefix4.is_some()
        || spec.prefixlen.is_some()
        || spec.nexthop4.is_some()
        || spec.metric.is_some()
        || spec.distance.is_some();
    let has_if = spec.ifindex.is_some() || spec.ifname.is_some();

    let mut body = Vec::new();
    if cmd == 7 || (has_route && !has_if) {
        let pfx = match spec.prefix4 {
            Some(IpAddr::V4(v4)) => v4.octets(),
            _ => [10, 0, 0, 0],
        };
        let pfx_len = spec.prefixlen.unwrap_or(24).min(32);
        let pfx_bytes = usize::from(pfx_len).div_ceil(8);
        let nh = match spec.nexthop4 {
            Some(IpAddr::V4(v4)) => v4.octets(),
            _ => [10, 0, 0, 1],
        };
        body.push(spec.routetype.unwrap_or(0));
        body.push(spec.routeflags.unwrap_or(0));
        body.push(0x07);
        body.push(pfx_len);
        if let Some(slice) = pfx.get(..pfx_bytes) {
            body.extend_from_slice(slice);
        }
        body.push(1);
        body.push(1);
        body.extend_from_slice(&nh);
        body.push(spec.distance.unwrap_or(0));
        body.extend_from_slice(&spec.metric.unwrap_or(0).to_be_bytes());
    } else if has_if {
        let mut name = [0u8; 20];
        let nb = spec.ifname.unwrap_or("eth0").as_bytes();
        let copy_len = nb.len().min(20);
        name[..copy_len].copy_from_slice(&nb[..copy_len]);
        body.extend_from_slice(&name);
        body.extend_from_slice(&spec.ifindex.unwrap_or(1).to_be_bytes());
    }

    let total_len = spec.zapilen.unwrap_or((hdr.len() + body.len()) as u16);
    let len_bytes = total_len.to_be_bytes();
    hdr[0] = len_bytes[0];
    hdr[1] = len_bytes[1];

    let mut out = Vec::with_capacity(hdr.len() + body.len() + payload_bytes.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&body);
    out.extend_from_slice(payload_bytes);
    out
}
