//! BitTorrent Mainline DHT Protocol (`btdht`) Layer 7 wire payload builder.
//!
//! Standard: BEP 5 BitTorrent Distributed Hash Table (Kademlia over UDP, bencode).

use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::BtdhtSpec;
use crate::builders::WireContext;

/// Appends a bencoded byte string (`<len>:<bytes>`).
fn push_bstr(out: &mut Vec<u8>, bytes: &[u8]) {
    let mut len_buf = alloc::string::String::new();
    let _ = write!(len_buf, "{}:", bytes.len());
    out.extend_from_slice(len_buf.as_bytes());
    out.extend_from_slice(bytes);
}

/// Appends a bencoded integer (`i<val>e`).
fn push_bint(out: &mut Vec<u8>, val: i64) {
    let mut buf = alloc::string::String::new();
    let _ = write!(buf, "i{val}e");
    out.extend_from_slice(buf.as_bytes());
}

/// Builds a `btdht` wire payload from `spec` and `payload_bytes`.
pub fn build_btdht_payload(
    _ctx: &WireContext<'_>,
    spec: &BtdhtSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let msgtype = spec.msgtype.unwrap_or("q");
    let query = spec.query.unwrap_or("ping");
    let txid = spec.txid.unwrap_or("aa").as_bytes();
    let nodeid = spec.nodeid.unwrap_or("abcdefghij0123456789").as_bytes();
    let mut out = Vec::with_capacity(96 + payload_bytes.len());
    out.push(b'd');
    match msgtype {
        "r" => {
            push_bstr(&mut out, b"r");
            out.push(b'd');
            push_bstr(&mut out, b"id");
            push_bstr(&mut out, nodeid);
            if let Some(tok) = spec.token
                && !tok.is_empty()
            {
                push_bstr(&mut out, b"token");
                push_bstr(&mut out, tok.as_bytes());
            }
            out.push(b'e');
        }
        "e" => {
            push_bstr(&mut out, b"e");
            out.push(b'l');
            push_bint(&mut out, i64::from(spec.errcode.unwrap_or(201)));
            push_bstr(&mut out, spec.errmsg.unwrap_or("Generic Error").as_bytes());
            out.push(b'e');
        }
        _ => {
            // Query dict keys in canonical bencode lexicographical order: a, q, t, y.
            push_bstr(&mut out, b"a");
            out.push(b'd');
            push_bstr(&mut out, b"id");
            push_bstr(&mut out, nodeid);
            if let Some(true) = spec.impliedport {
                push_bstr(&mut out, b"implied_port");
                push_bint(&mut out, 1);
            }
            if let Some(ih) = spec.infohash.as_deref()
                && !ih.is_empty()
            {
                push_bstr(&mut out, b"info_hash");
                push_bstr(&mut out, ih);
            }
            if query == "announce_peer" || spec.port.is_some() {
                push_bstr(&mut out, b"port");
                push_bint(&mut out, i64::from(spec.port.unwrap_or(6881)));
            }
            if let Some(tgt) = spec.target.as_deref()
                && !tgt.is_empty()
            {
                push_bstr(&mut out, b"target");
                push_bstr(&mut out, tgt);
            }
            if let Some(tok) = spec.token
                && !tok.is_empty()
            {
                push_bstr(&mut out, b"token");
                push_bstr(&mut out, tok.as_bytes());
            }
            out.push(b'e');
            push_bstr(&mut out, b"q");
            push_bstr(&mut out, query.as_bytes());
        }
    }
    push_bstr(&mut out, b"t");
    push_bstr(&mut out, txid);
    push_bstr(&mut out, b"y");
    push_bstr(&mut out, msgtype.as_bytes());
    out.push(b'e');
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
