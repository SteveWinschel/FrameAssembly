//! Inter-Asterisk eXchange v2 (`iax2`) wire payload builder.
//!
//! Standard: RFC 5456.

use crate::ast::Iax2Spec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `iax2` wire payload from `spec` and `payload_bytes`.
pub fn build_iax2_payload(
    _ctx: &WireContext<'_>,
    spec: &Iax2Spec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let srccall = spec.srccall.unwrap_or(1) & 0x7FFF;
    let timestamp = spec.timestamp.unwrap_or(1000);
    if spec.mini {
        let mut body = Vec::with_capacity(4 + payload_bytes.len());
        body.extend_from_slice(&srccall.to_be_bytes());
        body.extend_from_slice(&((timestamp & 0xFFFF) as u16).to_be_bytes());
        if !payload_bytes.is_empty() {
            body.extend_from_slice(payload_bytes);
        }
        return body;
    }
    let dstcall = spec.dstcall.unwrap_or(0) & 0x7FFF;
    let oseqno = spec.oseqno.unwrap_or(0);
    let iseqno = spec.iseqno.unwrap_or(0);
    let mut frametype = 6u8;
    let mut subclass = 0x1Eu8;
    if spec.newcall {
        subclass = 0x01;
    }
    if spec.ping {
        subclass = 0x02;
    }
    if spec.pong {
        subclass = 0x03;
    }
    if spec.ackframe {
        subclass = 0x04;
    }
    if spec.hangup {
        subclass = 0x05;
    }
    if spec.accept {
        subclass = 0x07;
    }
    if spec.regreq {
        subclass = 0x0D;
    }
    if spec.poke {
        subclass = 0x1E;
    }
    if let Some(ft) = spec.frametype {
        frametype = ft;
    }
    if let Some(sc) = spec.subclass {
        subclass = sc;
    }

    let mut body = Vec::with_capacity(12 + payload_bytes.len());
    body.extend_from_slice(&(0x8000 | srccall).to_be_bytes());
    body.extend_from_slice(&dstcall.to_be_bytes());
    body.extend_from_slice(&timestamp.to_be_bytes());
    body.extend_from_slice(&[oseqno, iseqno, frametype, subclass]);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
