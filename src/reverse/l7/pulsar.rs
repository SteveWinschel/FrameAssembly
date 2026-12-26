//! Apache Pulsar Binary Protocol (`pulsar`) reverse decompiler.
//!
//! Standard: Apache Pulsar Binary Protocol Spec (<https://pulsar.apache.org/docs/developing-binary-protocol/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l7::pulsar::DEFAULT_CMDPB;
use crate::reverse::carriers::{c_be_u32, push_bytes_if};
use crate::reverse::l7::is_printable_ascii_str;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Decodes a bounded protobuf base-128 varint (at most 10 bytes).
fn read_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for i in 0..10usize {
        let b = *buf.get(i)?;
        if shift == 63 && b > 1 {
            return None;
        }
        val |= u64::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Some((val, i + 1));
        }
        shift += 7;
    }
    None
}

/// Decoded fields of a Pulsar `BaseCommand` protobuf message.
type BaseCommandFields<'a> = (
    u8,
    Option<u64>,
    Option<u64>,
    Option<&'a str>,
    Option<u32>,
    Option<&'a str>,
);

/// Decodes a simple BaseCommand protobuf payload into `(cmdtype, reqid, seqid, clientver, protoversion, topic)`.
fn decode_base_cmd(pb: &[u8]) -> Option<BaseCommandFields<'_>> {
    if *pb.first()? != 0x08 {
        return None;
    }
    let (ct, u1) = read_varint(pb.get(1..)?)?;
    let cmdtype = u8::try_from(ct).ok()?;
    let rest = pb.get(1usize.checked_add(u1)?..)?;
    if *rest.first()? != 0x12 {
        return None;
    }
    let (slen, u2) = read_varint(rest.get(1..)?)?;
    let sub_start = 1usize.checked_add(u2)?;
    let sub_end = sub_start.checked_add(usize::try_from(slen).ok()?)?;
    if sub_end != rest.len() {
        return None;
    }
    let mut sub = rest.get(sub_start..sub_end)?;
    let (mut reqid, mut seqid, mut clientver, mut protoversion, mut topic) =
        (None, None, None, None, None);
    let mut iters = 0usize;
    while !sub.is_empty() {
        if iters >= 16 {
            return None;
        }
        iters += 1;
        let tag = *sub.first()?;
        sub = sub.get(1..)?;
        match tag {
            0x08 => {
                let (v, used) = read_varint(sub)?;
                reqid = Some(v);
                sub = sub.get(used..)?;
            }
            0x10 => {
                let (v, used) = read_varint(sub)?;
                seqid = Some(v);
                sub = sub.get(used..)?;
            }
            0x1A => {
                let (l, used) = read_varint(sub)?;
                let end = used.checked_add(usize::try_from(l).ok()?)?;
                clientver = Some(is_printable_ascii_str(sub.get(used..end)?)?);
                sub = sub.get(end..)?;
            }
            0x20 => {
                let (v, used) = read_varint(sub)?;
                protoversion = Some(u32::try_from(v).ok()?);
                sub = sub.get(used..)?;
            }
            0x2A => {
                let (l, used) = read_varint(sub)?;
                let end = used.checked_add(usize::try_from(l).ok()?)?;
                topic = Some(is_printable_ascii_str(sub.get(used..end)?)?);
                sub = sub.get(end..)?;
            }
            _ => return None,
        }
    }
    Some((cmdtype, reqid, seqid, clientver, protoversion, topic))
}

/// Attempts to dissect a `pulsar` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pulsar(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let totalsize = c_be_u32(payload, 0)?;
    let cmdsize = c_be_u32(payload, 4)?;
    let total_usize = usize::try_from(totalsize).ok()?;
    let cmd_usize = usize::try_from(cmdsize).ok()?;
    if total_usize < 4 || cmd_usize.checked_add(4)? > total_usize {
        return None;
    }
    let frame_end = 4usize.checked_add(total_usize)?;
    if payload.len() < frame_end {
        return None;
    }
    let cmd_end = 8usize.checked_add(cmd_usize)?;
    let cmdpb = payload.get(8..cmd_end)?;
    let body = payload.get(cmd_end..frame_end)?;
    let mut t = String::from("pulsar");
    if cmdpb != DEFAULT_CMDPB {
        if let Some((cmdtype, reqid, seqid, clientver, protoversion, topic)) =
            decode_base_cmd(cmdpb)
        {
            push_if(&mut t, "cmdtype", cmdtype, 2);
            if let Some(r) = reqid {
                let _ = core::fmt::Write::write_fmt(&mut t, format_args!(" reqid {r}"));
            }
            if let Some(s) = seqid {
                let _ = core::fmt::Write::write_fmt(&mut t, format_args!(" seqid {s}"));
            }
            if let Some(cv) = clientver {
                push_str_if(&mut t, "clientver", cv, "10");
            }
            if let Some(pv) = protoversion {
                let _ = core::fmt::Write::write_fmt(&mut t, format_args!(" protoversion {pv}"));
            }
            if let Some(tp) = topic {
                push_str_if(&mut t, "topic", tp, "");
            }
        } else {
            push_bytes_if(&mut t, "cmdpb", cmdpb, DEFAULT_CMDPB);
        }
    }
    push_bytes_if(&mut t, "body", body, &[]);
    Some(sd(Protocol::Pulsar, t, payload.get(frame_end..)?.to_vec()))
}
