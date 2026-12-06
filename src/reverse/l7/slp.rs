//! Service Location Protocol v2 (SLP, RFC 2608) Layer 7 reverse decompiler.
//!
//! This module implements fuzz-safe reverse dissection for `slp` packets on UDP or TCP port
//! `427`. It strictly validates SLPv2 framing (`version = 2`, 24-bit big-endian length ==
//! packet length, zero flags and extension offsets, `"en"` language tag) across `SrvRqst`,
//! `SrvRply`, `SrvReg`, `AttrRqst`, and `SrvTypeRqst`, recovering `xid`, `srvtype`, `url`, and
//! `scopelist`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::{Protocol, TransportProto};
use crate::reverse::{ProtocolDissection, push_if};

use super::{checked_be_u16, push_str_if};

/// Reads an SLPv2 16-bit BE length-prefixed UTF-8 string from `buf`.
fn read_slp_str(buf: &[u8]) -> Option<(&str, &[u8])> {
    let len = checked_be_u16(buf, 0)? as usize;
    let end = 2usize.checked_add(len)?;
    let s = core::str::from_utf8(buf.get(2..end)?).ok()?;
    Some((s, buf.get(end..)?))
}

/// Reads an SLPv2 URL Entry (`reserved = 0`, `lifetime = 600`, `url`, `num_auths = 0`).
fn read_slp_url_entry(buf: &[u8]) -> Option<(&str, &[u8])> {
    if buf.first() != Some(&0) || checked_be_u16(buf, 1)? != 600 {
        return None;
    }
    let (url, rem) = read_slp_str(buf.get(3..)?)?;
    if rem.first() != Some(&0) {
        return None;
    }
    Some((url, rem.get(1..)?))
}

/// Dissects an RFC 2608 SLPv2 message over UDP, TCP, or universal carriers on port `427`.
pub(crate) fn dissect_slp(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    let valid_tp = transport == TransportProto::Udp
        || transport == TransportProto::Tcp
        || transport.is_universal_carrier();
    if !valid_tp || !(src_port == 427 || dst_port == 427) || payload.len() < 16 {
        return None;
    }

    if payload[0] != 0x02 {
        return None;
    }
    let func_id = payload[1];
    let total_len = u32::from_be_bytes([0, payload[2], payload[3], payload[4]]) as usize;
    if total_len != payload.len() || checked_be_u16(payload, 5)? != 0 || payload[7..10] != [0, 0, 0]
    {
        return None;
    }
    let xid = checked_be_u16(payload, 10)?;
    let (lang, body) = read_slp_str(payload.get(12..)?)?;
    if lang != "en" {
        return None;
    }

    let mut tokens = String::from("slp");
    let mut residual = Vec::new();

    match func_id {
        1 => {
            let (pr, r1) = read_slp_str(body)?;
            let (srv_type, r2) = read_slp_str(r1)?;
            let (scopes, r3) = read_slp_str(r2)?;
            let (pred, r4) = read_slp_str(r3)?;
            let (spi, rem) = read_slp_str(r4)?;
            if !pr.is_empty() || !pred.is_empty() || !spi.is_empty() {
                return None;
            }
            push_if(&mut tokens, "xid", xid, 1);
            push_str_if(&mut tokens, "srvtype", srv_type, "service:test");
            push_str_if(&mut tokens, "scopelist", scopes, "DEFAULT");
            residual.extend_from_slice(rem);
        }
        2 => {
            if checked_be_u16(body, 0)? != 0 || checked_be_u16(body, 2)? != 1 {
                return None;
            }
            let (url, rem) = read_slp_url_entry(body.get(4..)?)?;
            tokens.push_str(" srvrply");
            push_if(&mut tokens, "xid", xid, 1);
            push_str_if(&mut tokens, "url", url, "service:test://192.0.2.10");
            residual.extend_from_slice(rem);
        }
        3 => {
            let (url, r1) = read_slp_url_entry(body)?;
            let (srv_type, r2) = read_slp_str(r1)?;
            let (scopes, r3) = read_slp_str(r2)?;
            let (attrs, r4) = read_slp_str(r3)?;
            if !attrs.is_empty() || r4.first() != Some(&0) {
                return None;
            }
            tokens.push_str(" srvreg");
            push_if(&mut tokens, "xid", xid, 1);
            push_str_if(&mut tokens, "srvtype", srv_type, "service:test");
            push_str_if(&mut tokens, "url", url, "service:test://192.0.2.10");
            push_str_if(&mut tokens, "scopelist", scopes, "DEFAULT");
            residual.extend_from_slice(r4.get(1..)?);
        }
        6 => {
            let (pr, r1) = read_slp_str(body)?;
            let (url, r2) = read_slp_str(r1)?;
            let (scopes, r3) = read_slp_str(r2)?;
            let (tags, r4) = read_slp_str(r3)?;
            let (spi, rem) = read_slp_str(r4)?;
            if !pr.is_empty() || !tags.is_empty() || !spi.is_empty() {
                return None;
            }
            tokens.push_str(" attrrqst");
            push_if(&mut tokens, "xid", xid, 1);
            push_str_if(&mut tokens, "url", url, "service:test://192.0.2.10");
            push_str_if(&mut tokens, "scopelist", scopes, "DEFAULT");
            residual.extend_from_slice(rem);
        }
        9 => {
            let (pr, r1) = read_slp_str(body)?;
            if !pr.is_empty() || checked_be_u16(r1, 0)? != 0xFFFF {
                return None;
            }
            let (scopes, rem) = read_slp_str(r1.get(2..)?)?;
            tokens.push_str(" srvtyperqst");
            push_if(&mut tokens, "xid", xid, 1);
            push_str_if(&mut tokens, "scopelist", scopes, "DEFAULT");
            residual.extend_from_slice(rem);
        }
        _ => return None,
    }

    Some(ProtocolDissection {
        protocol: Protocol::Slp,
        tokens,
        residual_payload: residual,
        explicit_transport: (transport == TransportProto::Tcp || transport.is_universal_carrier())
            .then_some(transport),
    })
}
