//! Service Location Protocol v2 (SLP, RFC 2608) Layer 7 wire payload builder.
//!
//! This module serializes [`SlpSpec`] into RFC 2608 Service Location Protocol v2 messages over
//! UDP or TCP port `427`. Every packet includes the 14-byte SLPv2 header (`version = 2`,
//! `function_id`, 24-bit big-endian total packet `length`, `flags`, `next_ext_offset = 0`,
//! `xid`, and `"en"` language tag) across `SrvRqst` (default), `SrvRply`, `SrvReg`, `AttrRqst`,
//! and `SrvTypeRqst`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::*;
use crate::builders::WireContext;

/// Appends a 16-bit big-endian length-prefixed UTF-8 SLP string.
fn push_slp_str(out: &mut Vec<u8>, raw: &str) {
    let decoded = crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw));
    let bytes = decoded.as_bytes();
    let len = bytes.len().min(u16::MAX as usize - 1);
    out.extend_from_slice(&(len as u16).to_be_bytes());
    out.extend_from_slice(&bytes[..len]);
}

/// Appends an RFC 2608 SLPv2 URL Entry (`reserved = 0`, `lifetime = 600`, `url`, `num_auths = 0`).
fn push_slp_url_entry(out: &mut Vec<u8>, url: &str) {
    out.push(0x00);
    out.extend_from_slice(&600u16.to_be_bytes());
    push_slp_str(out, url);
    out.push(0x00);
}

/// Builds an RFC 2608 SLPv2 message payload whose 24-bit header length equals the full slice.
pub fn build_slp_payload(_ctx: &WireContext, spec: &SlpSpec<'_>, payload_bytes: &[u8]) -> Vec<u8> {
    let xid = spec.xid.unwrap_or(1);
    let srv_type = spec.srv_type.unwrap_or("service:test");
    let url = spec.url.unwrap_or("service:test://192.0.2.10");
    let scopes = spec.scope_list.unwrap_or("DEFAULT");

    let mut body = Vec::with_capacity(64);
    let func_id: u8 = if spec.is_srv_rply {
        body.extend_from_slice(&0u16.to_be_bytes());
        body.extend_from_slice(&1u16.to_be_bytes());
        push_slp_url_entry(&mut body, url);
        2
    } else if spec.is_srv_reg {
        push_slp_url_entry(&mut body, url);
        push_slp_str(&mut body, srv_type);
        push_slp_str(&mut body, scopes);
        push_slp_str(&mut body, "");
        body.push(0x00);
        3
    } else if spec.is_attr_rqst {
        push_slp_str(&mut body, "");
        push_slp_str(&mut body, url);
        push_slp_str(&mut body, scopes);
        push_slp_str(&mut body, "");
        push_slp_str(&mut body, "");
        6
    } else if spec.is_srv_type_rqst {
        push_slp_str(&mut body, "");
        body.extend_from_slice(&0xFFFFu16.to_be_bytes());
        push_slp_str(&mut body, scopes);
        9
    } else {
        let _ = spec.is_srv_rqst;
        push_slp_str(&mut body, "");
        push_slp_str(&mut body, srv_type);
        push_slp_str(&mut body, scopes);
        push_slp_str(&mut body, "");
        push_slp_str(&mut body, "");
        1
    };

    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }

    let total = 16usize.saturating_add(body.len());
    let mut out = Vec::with_capacity(total);
    out.push(0x02);
    out.push(func_id);
    out.push(((total >> 16) & 0xFF) as u8);
    out.push(((total >> 8) & 0xFF) as u8);
    out.push((total & 0xFF) as u8);
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&[0u8; 3]);
    out.extend_from_slice(&xid.to_be_bytes());
    push_slp_str(&mut out, "en");
    out.extend_from_slice(&body);
    out
}
