//! 6LoWPAN over ZEPv2 / IEEE 802.15.4 (`sixlowpan`) Layer 7 wire payload builder.
//!
//! Standard: RFC 4944 / RFC 6282.

use alloc::vec::Vec;

use crate::ast::SixlowpanSpec;
use crate::builders::WireContext;
use crate::builders::carriers::{build_zep_v2_data, crc16_ieee802154};

use core::net::Ipv6Addr;

/// Default link-local source IPv6 address (`fe80::1`).
const DEF_SRC_V6: Ipv6Addr = Ipv6Addr::new(0xFE80, 0, 0, 0, 0, 0, 0, 1);

/// Default all-nodes multicast destination IPv6 address (`ff02::1`).
const DEF_DST_V6: Ipv6Addr = Ipv6Addr::new(0xFF02, 0, 0, 0, 0, 0, 0, 1);

/// Builds a `sixlowpan` wire payload from `spec` and `payload_bytes`.
pub fn build_sixlowpan_payload(
    _ctx: &WireContext<'_>,
    spec: &SixlowpanSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let channel = spec.channel.unwrap_or(11);
    let panid = spec.panid.unwrap_or(0x1234);
    let dispatch = spec.dispatch.unwrap_or(0x41);
    let hoplimit = spec.hoplimit.unwrap_or(64);
    let srcv6 = spec.srcv6.unwrap_or(DEF_SRC_V6);
    let dstv6 = spec.dstv6.unwrap_or(DEF_DST_V6);
    let inner = spec.innerdata.as_deref().unwrap_or(&[]);
    let plen = u16::try_from(inner.len()).unwrap_or(u16::MAX);
    let mut psdu = Vec::with_capacity(50 + inner.len() + 2);
    psdu.extend_from_slice(&0x8841u16.to_le_bytes());
    psdu.push(0x01);
    psdu.extend_from_slice(&panid.to_le_bytes());
    psdu.extend_from_slice(&[0x00, 0x00, 0x01, 0x00]);
    psdu.push(dispatch);
    psdu.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    psdu.extend_from_slice(&plen.to_be_bytes());
    psdu.push(0x3B);
    psdu.push(hoplimit);
    psdu.extend_from_slice(&srcv6.octets());
    psdu.extend_from_slice(&dstv6.octets());
    psdu.extend_from_slice(inner);
    let fcs = crc16_ieee802154(&psdu);
    psdu.extend_from_slice(&fcs.to_le_bytes());
    let mut body = build_zep_v2_data(channel, 1, 1, &psdu);
    if let Some(lqi_byte) = body.get_mut(8) {
        *lqi_byte = 200;
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
