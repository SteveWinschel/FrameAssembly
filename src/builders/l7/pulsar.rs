//! Apache Pulsar Binary Protocol (`pulsar`) Layer 7 wire payload builder.
//!
//! Standard: Apache Pulsar Binary Protocol Spec (<https://pulsar.apache.org/docs/developing-binary-protocol/>).

use alloc::vec::Vec;

use crate::ast::PulsarSpec;
use crate::builders::WireContext;

/// Default serialized BaseCommand protobuf (`CONNECT`, `client_version = "10"`).
pub(crate) const DEFAULT_CMDPB: &[u8] = &[0x08, 0x02, 0x12, 0x04, 0x1A, 0x02, 0x31, 0x30];

/// Appends a protobuf unsigned base-128 varint.
fn push_varint(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut b = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            b |= 0x80;
        }
        out.push(b);
        if val == 0 {
            break;
        }
    }
}

/// Appends a length-delimited protobuf field.
fn push_ld(out: &mut Vec<u8>, tag: u8, bytes: &[u8]) {
    out.push(tag);
    push_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// Builds a `pulsar` wire payload from `spec` and `payload_bytes`.
pub fn build_pulsar_payload(
    _ctx: &WireContext<'_>,
    spec: &PulsarSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let cmdpb = if let Some(pb) = spec.cmdpb.as_deref() {
        pb.to_vec()
    } else if spec.cmdtype.is_none()
        && spec.protoversion.is_none()
        && spec.clientver.is_none()
        && spec.topic.is_none()
        && spec.reqid.is_none()
        && spec.seqid.is_none()
    {
        DEFAULT_CMDPB.to_vec()
    } else {
        let mut pb = Vec::with_capacity(32);
        let cmdtype = spec.cmdtype.unwrap_or(2);
        pb.push(0x08);
        push_varint(&mut pb, u64::from(cmdtype));
        let mut sub = Vec::with_capacity(24);
        if let Some(r) = spec.reqid {
            sub.push(0x08);
            push_varint(&mut sub, r);
        }
        if let Some(s) = spec.seqid {
            sub.push(0x10);
            push_varint(&mut sub, s);
        }
        if let Some(cv) = spec.clientver {
            push_ld(&mut sub, 0x1A, cv.as_bytes());
        } else if cmdtype == 2
            && spec.topic.is_none()
            && spec.reqid.is_none()
            && spec.seqid.is_none()
        {
            push_ld(&mut sub, 0x1A, b"10");
        }
        if let Some(pv) = spec.protoversion {
            sub.push(0x20);
            push_varint(&mut sub, u64::from(pv));
        }
        if let Some(tp) = spec.topic {
            push_ld(&mut sub, 0x2A, tp.as_bytes());
        }
        push_ld(&mut pb, 0x12, &sub);
        pb
    };
    let tail = spec.body.as_deref().unwrap_or(&[]);
    let cmdsize = spec.cmdsize.unwrap_or(cmdpb.len() as u32);
    let totalsize = spec
        .totalsize
        .unwrap_or((4 + cmdpb.len() + tail.len()) as u32);
    let mut out = Vec::with_capacity(8 + cmdpb.len() + tail.len() + payload_bytes.len());
    out.extend_from_slice(&totalsize.to_be_bytes());
    out.extend_from_slice(&cmdsize.to_be_bytes());
    out.extend_from_slice(&cmdpb);
    out.extend_from_slice(tail);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
