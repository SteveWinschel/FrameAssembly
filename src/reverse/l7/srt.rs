//! Secure Reliable Transport (SRT) Layer 7 reverse decompiler.
//!
//! This module implements fuzz-safe reverse dissection for `srt` UDP packets on port `4200`.
//! It validates SRT Control (`HANDSHAKE` with HSv5 `0x4A17` magic and optional word-swapped `SID`
//! extensions, `KEEPALIVE`, `ACK`, `NAK`, `SHUTDOWN`) and `DATA` packet framing, extracts
//! `sockid`, `seqnum`, `ts`, and `streamid` modifiers, and preserves custom user bytes in
//! `residual_payload`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::{Protocol, TransportProto};
use crate::reverse::{ProtocolDissection, push_if};

use super::{checked_be_u16, checked_be_u32, push_str_mod};

/// Expected fixed 16-byte SRT `HSREQ` extension (`type = 1`, `len = 3` words).
const EXPECTED_HSREQ: [u8; 16] = [
    0x00, 0x01, 0x00, 0x03, 0x00, 0x01, 0x04, 0x02, 0x00, 0x00, 0x00, 0xBF, 0x00, 0x78, 0x00, 0x78,
];

/// Decodes `HSREQ` (`0x0001`) + word-swapped `SID` (`0x0005`) handshake extensions if present.
fn decode_srt_stream_id_exts(ext: &[u8]) -> Option<(String, &[u8])> {
    let after_hsreq = ext.strip_prefix(EXPECTED_HSREQ.as_slice())?;
    let ext_type = checked_be_u16(after_hsreq, 0)?;
    let words = checked_be_u16(after_hsreq, 2)? as usize;
    if ext_type != 5 || words == 0 {
        return None;
    }
    let byte_len = words.checked_mul(4)?;
    let body = after_hsreq.get(4..4usize.checked_add(byte_len)?)?;
    let mut unswapped = Vec::with_capacity(byte_len);
    for chunk in body.as_chunks::<4>().0 {
        unswapped.extend_from_slice(&[chunk[3], chunk[2], chunk[1], chunk[0]]);
    }
    while unswapped.last() == Some(&0) {
        unswapped.pop();
    }
    let sid = String::from_utf8(unswapped).ok()?;
    Some((sid, after_hsreq.get(4 + byte_len..)?))
}

/// Dissects an SRT control or data packet over UDP or universal carriers on port `4200`.
pub(crate) fn dissect_srt(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    if !(transport == TransportProto::Udp || transport.is_universal_carrier())
        || !(src_port == 4200 || dst_port == 4200)
        || payload.len() < 16
    {
        return None;
    }

    let is_ctrl = (payload[0] & 0x80) != 0;
    let ts = checked_be_u32(payload, 8)?;
    let dst_sock = checked_be_u32(payload, 12)?;
    let mut tokens = String::from("srt");
    let mut residual = Vec::new();

    if !is_ctrl {
        let seq = checked_be_u32(payload, 0)?;
        let msg_hdr = checked_be_u32(payload, 4)?;
        if msg_hdr != 0xC000_0001 {
            return None;
        }
        tokens.push_str(" data");
        push_if(&mut tokens, "sockid", dst_sock, 1);
        push_if(&mut tokens, "seqnum", seq, 1);
        push_if(&mut tokens, "ts", ts, 1000);
        let data = payload.get(16..)?;
        if data != b"SRT" {
            residual.extend_from_slice(data);
        }
        return Some(ProtocolDissection {
            protocol: Protocol::Srt,
            tokens,
            residual_payload: residual,
            explicit_transport: None,
        });
    }

    let ctrl_type = checked_be_u16(payload, 0)?;
    let sub_type = checked_be_u16(payload, 2)?;
    if sub_type != 0 {
        return None;
    }
    let info = checked_be_u32(payload, 4)?;

    match ctrl_type {
        0x8000 => {
            if info != 0 || dst_sock != 0 || payload.len() < 64 {
                return None;
            }
            let cif = payload.get(16..64)?;
            let ver = checked_be_u32(cif, 0)?;
            let ext_field = checked_be_u32(cif, 4)?;
            let isn = checked_be_u32(cif, 8)?;
            let mtu = checked_be_u32(cif, 12)?;
            let fc = checked_be_u32(cif, 16)?;
            let hs_type = checked_be_u32(cif, 20)?;
            let src_sock = checked_be_u32(cif, 24)?;
            let cookie = checked_be_u32(cif, 28)?;
            let peer_ip = cif.get(32..48)?;
            if ver != 5
                || ext_field != 0x0000_4A17
                || mtu != 1500
                || fc != 8192
                || hs_type != 0xFFFF_FFFF
                || cookie != 0x1234_5678
                || peer_ip != [0x7F, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
            {
                return None;
            }
            push_if(&mut tokens, "sockid", src_sock, 1);
            push_if(&mut tokens, "seqnum", isn, 1000);
            push_if(&mut tokens, "ts", ts, 1000);

            let ext = payload.get(64..)?;
            if let Some((sid, rem)) = decode_srt_stream_id_exts(ext) {
                push_str_mod(&mut tokens, "streamid", &sid);
                residual.extend_from_slice(rem);
            } else {
                residual.extend_from_slice(ext);
            }
        }
        0x8001 | 0x8005 => {
            if payload.len() < 20 || info != 0 || checked_be_u32(payload, 16)? != 0 {
                return None;
            }
            tokens.push_str(if ctrl_type == 0x8001 {
                " keepalive"
            } else {
                " shutdown"
            });
            push_if(&mut tokens, "sockid", dst_sock, 1);
            push_if(&mut tokens, "ts", ts, 1000);
            residual.extend_from_slice(payload.get(20..)?);
        }
        0x8002 => {
            if payload.len() < 20 {
                return None;
            }
            let ack_seq = checked_be_u32(payload, 16)?;
            if info != ack_seq {
                return None;
            }
            tokens.push_str(" ack");
            push_if(&mut tokens, "sockid", dst_sock, 1);
            push_if(&mut tokens, "seqnum", ack_seq, 1);
            push_if(&mut tokens, "ts", ts, 1000);
            residual.extend_from_slice(payload.get(20..)?);
        }
        0x8003 => {
            if payload.len() < 20 || info != 0 {
                return None;
            }
            let loss_seq = checked_be_u32(payload, 16)?;
            tokens.push_str(" nak");
            push_if(&mut tokens, "sockid", dst_sock, 1);
            push_if(&mut tokens, "seqnum", loss_seq, 1);
            push_if(&mut tokens, "ts", ts, 1000);
            residual.extend_from_slice(payload.get(20..)?);
        }
        _ => return None,
    }

    Some(ProtocolDissection {
        protocol: Protocol::Srt,
        tokens,
        residual_payload: residual,
        explicit_transport: None,
    })
}
