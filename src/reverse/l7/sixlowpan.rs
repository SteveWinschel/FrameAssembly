//! 6LoWPAN over ZEPv2 / IEEE 802.15.4 (`sixlowpan`) reverse decompiler.
//!
//! Standard: RFC 4944 / RFC 6282.

use alloc::string::String;
use core::net::Ipv6Addr;

use crate::ast::Protocol;
use crate::builders::carriers::crc16_ieee802154;
use crate::reverse::carriers::{c_be_u16, c_le_u16, parse_zep_v2_data, push_bytes_if};
use crate::reverse::{ProtocolDissection, ipv6_at, push_if, push_ip_if};

/// Default link-local source IPv6 address (`fe80::1`).
const DEF_SRC_V6: Ipv6Addr = Ipv6Addr::new(0xFE80, 0, 0, 0, 0, 0, 0, 1);

/// Default all-nodes multicast destination IPv6 address (`ff02::1`).
const DEF_DST_V6: Ipv6Addr = Ipv6Addr::new(0xFF02, 0, 0, 0, 0, 0, 0, 1);

/// Attempts to dissect a `sixlowpan` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_sixlowpan(payload: &[u8]) -> Option<ProtocolDissection> {
    let (channel, _dev, _seq, psdu) = parse_zep_v2_data(payload)?;
    let body_len = psdu.len().checked_sub(2)?;
    let (body, fcs) = psdu.split_at_checked(body_len)?;
    if body.len() < 50 || fcs != crc16_ieee802154(body).to_le_bytes() {
        return None;
    }
    if c_le_u16(body, 0)? != 0x8841 || (*body.get(10)? >> 4) != 6 || *body.get(16)? != 0x3B {
        return None;
    }
    let panid = c_le_u16(body, 3)?;
    let dispatch = *body.get(9)?;
    let plen = usize::from(c_be_u16(body, 14)?);
    let inner_end = 50usize.checked_add(plen)?;
    if inner_end > body.len() {
        return None;
    }
    let hoplimit = *body.get(17)?;
    let srcv6 = ipv6_at(body, 18);
    let dstv6 = ipv6_at(body, 34);
    let inner = body.get(50..inner_end)?;
    let mut tokens = String::from("sixlowpan");
    push_if(&mut tokens, "channel", channel, 11);
    push_if(&mut tokens, "panid", panid, 0x1234);
    push_if(&mut tokens, "dispatch", dispatch, 0x41);
    push_if(&mut tokens, "hoplimit", hoplimit, 64);
    push_ip_if(&mut tokens, "srcv6", srcv6, DEF_SRC_V6);
    push_ip_if(&mut tokens, "dstv6", dstv6, DEF_DST_V6);
    push_bytes_if(&mut tokens, "innerdata", inner, &[]);
    Some(ProtocolDissection {
        protocol: Protocol::Sixlowpan,
        tokens,
        residual_payload: payload
            .get(32usize.checked_add(psdu.len())?..)
            .unwrap_or(&[])
            .to_vec(),
        explicit_transport: None,
    })
}
