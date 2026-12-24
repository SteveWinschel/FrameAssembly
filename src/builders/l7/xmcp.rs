//! eXtensible Messaging Client Protocol (XMCP) (`xmcp`) wire payload builder.
//!
//! Standard: Cisco XMCP Draft (STUN-derived, TCP 4788).

use alloc::vec::Vec;

use crate::ast::XmcpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `xmcp` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x01, 0x00, 0x00, 0x7f, 0x5a, 0x68, 0x42, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

/// Appends a 4-byte-padded STUN/XMCP TLV attribute to `out`.
fn push_attr(out: &mut Vec<u8>, attr_type: u16, value: &[u8]) {
    out.extend_from_slice(&attr_type.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    let pad = (4 - (value.len() % 4)) % 4;
    for _ in 0..pad {
        out.push(0);
    }
}

/// Builds an `xmcp` wire payload from `spec` and `payload_bytes`.
pub fn build_xmcp_payload(
    _ctx: &WireContext<'_>,
    spec: &XmcpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == XmcpSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let class = u16::from(spec.msgclass.unwrap_or(0) & 0x03);
    let method = spec.msgmethod.unwrap_or(1) & 0x0fff;
    let msgtype = ((class & 1) << 4)
        | ((class & 2) << 7)
        | (method & 0x000f)
        | ((method & 0x0070) << 1)
        | ((method & 0x0f80) << 2);
    let magic = spec.magic.unwrap_or(0x7f5a_6842);
    let mut txid = [0u8; 12];
    if let Some(ref tx) = spec.txid {
        let n = tx.len().min(12);
        txid[..n].copy_from_slice(&tx[..n]);
    }

    let mut attrs = Vec::new();
    if let Some(v) = spec.username
        && !v.is_empty()
    {
        push_attr(&mut attrs, 0x0006, v.as_bytes());
    }
    if spec.errcode.is_some() || spec.reason.is_some() {
        let code = spec.errcode.unwrap_or(0);
        let reason = spec.reason.unwrap_or("").as_bytes();
        let mut val = Vec::with_capacity(4 + reason.len());
        val.push(0);
        val.push(0);
        val.push((code / 100) as u8);
        val.push((code % 100) as u8);
        val.extend_from_slice(reason);
        push_attr(&mut attrs, 0x0009, &val);
    }
    if let Some(v) = spec.realm
        && !v.is_empty()
    {
        push_attr(&mut attrs, 0x0014, v.as_bytes());
    }
    if let Some(v) = spec.nonce
        && !v.is_empty()
    {
        push_attr(&mut attrs, 0x0015, v.as_bytes());
    }
    if let Some(v) = spec.clientname
        && !v.is_empty()
    {
        push_attr(&mut attrs, 0x0019, v.as_bytes());
    }
    if let Some(v) = spec.clienthandle
        && v != 0
    {
        push_attr(&mut attrs, 0x001a, &v.to_be_bytes());
    }
    if let Some(v) = spec.domainname
        && !v.is_empty()
    {
        push_attr(&mut attrs, 0x001b, v.as_bytes());
    }
    if spec.serviceid.is_some() || spec.servicever.is_some() {
        let mut val = [0u8; 4];
        val[..2].copy_from_slice(&spec.serviceid.unwrap_or(0).to_be_bytes());
        val[2..].copy_from_slice(&spec.servicever.unwrap_or(0).to_be_bytes());
        push_attr(&mut attrs, 0x001c, &val);
    }

    let mut out = Vec::with_capacity(20 + attrs.len() + payload_bytes.len());
    out.extend_from_slice(&msgtype.to_be_bytes());
    out.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    out.extend_from_slice(&magic.to_be_bytes());
    out.extend_from_slice(&txid);
    out.extend_from_slice(&attrs);
    out.extend_from_slice(payload_bytes);
    out
}
