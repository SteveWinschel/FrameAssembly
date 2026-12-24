//! Gadu-Gadu IM Protocol (`gadugadu`) wire payload builder.
//!
//! Standard: Gadu-Gadu Binary Protocol (TCP 8074).

use alloc::vec::Vec;
use core::net::IpAddr;

use crate::ast::GadugaduSpec;
use crate::builders::WireContext;

/// Builds a `gadugadu` wire payload from `spec` and `payload_bytes`.
pub fn build_gadugadu_payload(
    _ctx: &WireContext<'_>,
    spec: &GadugaduSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let pkttype = spec.pkttype.unwrap_or(0x0015);
    let uin = spec.uin.unwrap_or(0);
    let hashtype = spec.hashtype.unwrap_or(2);
    let loginhash = spec.loginhash.as_deref().unwrap_or(&[]);
    let clientstatus = spec.clientstatus.unwrap_or(0);
    let clientproto = spec.clientproto.unwrap_or(0);
    let clientver = spec.clientver.unwrap_or("");
    let localip = match spec.localip {
        Some(IpAddr::V4(v4)) => v4.octets(),
        _ => [0, 0, 0, 0],
    };
    let localport = spec.localport.unwrap_or(0);
    let msgseq = spec.msgseq.unwrap_or(0);
    let msgtext = spec.msgtext.unwrap_or("");

    let has_body = uin != 0
        || hashtype != 2
        || !loginhash.is_empty()
        || clientstatus != 0
        || clientproto != 0
        || !clientver.is_empty()
        || localip != [0, 0, 0, 0]
        || localport != 0
        || msgseq != 0
        || !msgtext.is_empty();

    let mut pkt_body = Vec::new();
    if has_body {
        if matches!(pkttype, 0x000b | 0x002d) && (msgseq != 0 || !msgtext.is_empty()) {
            pkt_body.extend_from_slice(&uin.to_le_bytes());
            pkt_body.extend_from_slice(&msgseq.to_le_bytes());
            pkt_body.extend_from_slice(&clientstatus.to_le_bytes());
            pkt_body.extend_from_slice(msgtext.as_bytes());
        } else {
            let hlen = u8::try_from(loginhash.len()).unwrap_or(u8::MAX);
            let vbytes = clientver.as_bytes();
            let vlen = u8::try_from(vbytes.len()).unwrap_or(u8::MAX);
            let mbytes = msgtext.as_bytes();
            let mlen = u16::try_from(mbytes.len()).unwrap_or(u16::MAX);
            pkt_body.extend_from_slice(&uin.to_le_bytes());
            pkt_body.push(hashtype);
            pkt_body.push(hlen);
            pkt_body.extend_from_slice(&loginhash[..usize::from(hlen)]);
            pkt_body.extend_from_slice(&clientstatus.to_le_bytes());
            pkt_body.extend_from_slice(&clientproto.to_le_bytes());
            pkt_body.extend_from_slice(&localip);
            pkt_body.extend_from_slice(&localport.to_le_bytes());
            pkt_body.push(vlen);
            pkt_body.extend_from_slice(&vbytes[..usize::from(vlen)]);
            pkt_body.extend_from_slice(&msgseq.to_le_bytes());
            pkt_body.extend_from_slice(&mlen.to_le_bytes());
            pkt_body.extend_from_slice(&mbytes[..usize::from(mlen)]);
        }
    }

    let pkt_len = u32::try_from(pkt_body.len()).unwrap_or(u32::MAX);
    let mut body = Vec::with_capacity(8 + pkt_body.len() + payload_bytes.len());
    body.extend_from_slice(&pkttype.to_le_bytes());
    body.extend_from_slice(&pkt_len.to_le_bytes());
    body.extend_from_slice(&pkt_body);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
