//! Babel Routing Protocol (RFC 8966) Layer 3 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for RFC 8966 Babel (`babel`)
//! packets carried over UDP port `6696`. It validates the 4-byte `[42, 2, body_len]` header and
//! iterates through TLVs (`hello`, `ihu`, `update`, `routereq`, `seqnoreq`) to recover `seqno`,
//! `interval`, `metric`, `prefix`, and prefix length `plen`.

use alloc::string::String;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, be_u16, push_if, push_ip_if, sd};

/// Reconstructs an [`IpAddr`] from a Babel Address Encoding (`ae`) and truncated prefix bytes.
fn decode_babel_prefix(ae: u8, bytes: &[u8]) -> Option<IpAddr> {
    match ae {
        1 => {
            if bytes.len() > 4 {
                return None;
            }
            let mut octets = [0u8; 4];
            octets[..bytes.len()].copy_from_slice(bytes);
            Some(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        2 => {
            if bytes.len() > 16 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets[..bytes.len()].copy_from_slice(bytes);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

/// Decompiles an RFC 8966 `babel` UDP payload (port `6696`) into a [`ProtocolDissection`].
pub(crate) fn dissect_babel(b: &[u8], is_ipv6: bool) -> Option<ProtocolDissection> {
    if b.len() < 4 || b[0] != 42 || b[1] != 2 {
        return None;
    }
    let body_len = usize::from(be_u16(b, 2));
    if 4 + body_len > b.len() {
        return None;
    }
    let body = b.get(4..4 + body_len)?;

    let mut msg: Option<&'static str> = None;
    let mut seqno: Option<u16> = None;
    let mut interval: Option<u16> = None;
    let mut metric: Option<u16> = None;
    let mut prefix: Option<IpAddr> = None;
    let mut plen: Option<u8> = None;

    let mut pos = 0usize;
    while pos < body.len() {
        let tlv_type = *body.get(pos)?;
        if tlv_type == 0 {
            pos += 1;
            continue;
        }
        if pos + 2 > body.len() {
            return None;
        }
        let tlv_len = usize::from(*body.get(pos + 1)?);
        let next = pos.checked_add(2)?.checked_add(tlv_len)?;
        if next > body.len() {
            return None;
        }
        let val = body.get(pos + 2..next)?;
        match tlv_type {
            4 if val.len() >= 6 && msg.is_none() => {
                msg = Some("hello");
                seqno = Some(be_u16(val, 2));
                interval = Some(be_u16(val, 4));
            }
            5 if val.len() >= 6 && msg.is_none() => {
                msg = Some("ihu");
                let ae = val[0];
                metric = Some(be_u16(val, 2));
                interval = Some(be_u16(val, 4));
                prefix = decode_babel_prefix(ae, val.get(6..).unwrap_or(&[]));
            }
            7 => {}
            8 if val.len() >= 10 && msg.is_none() => {
                msg = Some("update");
                let ae = val[0];
                let p = val[2];
                interval = Some(be_u16(val, 4));
                seqno = Some(be_u16(val, 6));
                metric = Some(be_u16(val, 8));
                prefix = decode_babel_prefix(ae, val.get(10..).unwrap_or(&[]));
                plen = Some(p);
            }
            9 if val.len() >= 2 && msg.is_none() => {
                msg = Some("routereq");
                let ae = val[0];
                if ae != 0 {
                    plen = Some(val[1]);
                    prefix = decode_babel_prefix(ae, val.get(2..).unwrap_or(&[]));
                }
            }
            10 if val.len() >= 14 && msg.is_none() => {
                msg = Some("seqnoreq");
                let ae = val[0];
                plen = Some(val[1]);
                seqno = Some(be_u16(val, 2));
                prefix = decode_babel_prefix(ae, val.get(14..).unwrap_or(&[]));
            }
            _ => {}
        }
        pos = next;
    }

    let msg_name = msg?;
    let mut t = String::from("babel");
    if msg_name != "hello" {
        t.push(' ');
        t.push_str(msg_name);
    }
    if let Some(s) = seqno {
        push_if(&mut t, "seqno", s, 1);
    }
    if let Some(iv) = interval {
        push_if(&mut t, "interval", iv, 400);
    }
    if let Some(m) = metric {
        push_if(&mut t, "metric", m, 96);
    }
    let default_prefix = if is_ipv6 {
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0DB8, 0, 0, 0, 0, 0, 0))
    } else {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0))
    };
    if let Some(p) = prefix {
        push_ip_if(&mut t, "prefix", p, default_prefix);
        if let Some(pl) = plen {
            let def_plen = if p.is_ipv6() { 64 } else { 24 };
            push_if(&mut t, "plen", pl, def_plen);
        }
    } else if let Some(pl) = plen {
        let def_plen = if is_ipv6 { 64 } else { 24 };
        push_if(&mut t, "plen", pl, def_plen);
    }

    let rem = b.get(4 + body_len..).unwrap_or(&[]).to_vec();
    Some(sd(Protocol::Babel, t, rem))
}
