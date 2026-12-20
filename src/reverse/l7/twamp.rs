//! Two-Way Active Measurement Protocol (`twamp`, RFC 5357 / RFC 8762 / RFC 8972 STAMP) decompiler.
//!
//! This module implements the fuzz-safe reverse dissector for RFC 5357 `twamp` and RFC 8762/8972
//! STAMP measurement and control messages carried over UDP port `862` (`TWAMP-Test` / `STAMP`
//! Session-Sender and Session-Reflector packets with `ssid` and optional offset-44 TLVs) and TCP
//! port `862` (`TWAMP-Control`). It preserves explicit transport overrides cleanly across TCP,
//! UDP, and SCTP and elides default `seqnum`, `timestamp`, `errorestimate`, `senderttl`, and
//! `27`-byte TWAMP padding values.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::{Protocol, TransportProto};
use crate::reverse::{ProtocolDissection, be_u16, be_u32, be_u64, sd, sd_tp};

/// Dissects an RFC 5357 `twamp` / RFC 8762 STAMP packet across TCP, UDP, and SCTP on port `862`.
pub(crate) fn dissect_twamp(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    if src_port != 862 && dst_port != 862 {
        return None;
    }
    match transport {
        TransportProto::Tcp => dissect_twamp_control(payload),
        TransportProto::Udp => dissect_twamp_test(payload),
        tp if tp.is_universal_carrier() => dissect_twamp_test(payload)
            .or_else(|| dissect_twamp_control(payload))
            .map(|mut d| {
                d.explicit_transport = Some(tp);
                d
            }),
        _ => None,
    }
}

/// Dissects a TCP port `862` TWAMP-Control signaling message.
fn dissect_twamp_control(payload: &[u8]) -> Option<ProtocolDissection> {
    match payload.len() {
        64 if payload.get(0..12) == Some(&[0u8; 12])
            && payload.get(16..48) == Some(&[0u8; 32])
            && payload.get(52..64) == Some(&[0u8; 12]) =>
        {
            let mode = be_u32(payload, 12);
            let count = be_u32(payload, 48);
            if mode == 0 {
                return None;
            }
            let mut tokens = String::from("twamp greeting");
            if mode != 1 {
                let _ = write!(tokens, " mode {mode}");
            }
            if count != 1024 {
                let _ = write!(tokens, " count {count}");
            }
            Some(sd_tp(
                Protocol::Twamp,
                tokens,
                Vec::new(),
                TransportProto::Tcp,
            ))
        }
        164 if payload.get(4..164) == Some(&[0u8; 160]) => {
            let mode = be_u32(payload, 0);
            if mode == 0 {
                return None;
            }
            let mut tokens = String::from("twamp setupresponse");
            if mode != 1 {
                let _ = write!(tokens, " mode {mode}");
            }
            Some(sd_tp(
                Protocol::Twamp,
                tokens,
                Vec::new(),
                TransportProto::Tcp,
            ))
        }
        48 if payload.get(0..15) == Some(&[0u8; 15])
            && payload.get(16..32) == Some(&[0u8; 16])
            && payload.get(40..48) == Some(&[0u8; 8]) =>
        {
            let status = payload[15];
            let ts = be_u64(payload, 32);
            let mut tokens = String::from("twamp serverstart");
            if status != 0 {
                let _ = write!(tokens, " status {status}");
            }
            if ts != 0 {
                let _ = write!(tokens, " timestamp 0x{ts:016x}");
            }
            Some(sd_tp(
                Protocol::Twamp,
                tokens,
                Vec::new(),
                TransportProto::Tcp,
            ))
        }
        48 if payload[1] == 0 && payload.get(4..48) == Some(&[0u8; 44]) => {
            let status = payload[0];
            let port = be_u16(payload, 2);
            if port == 0 && status == 0 {
                return None;
            }
            let mut tokens = String::from("twamp acceptsession");
            if status != 0 {
                let _ = write!(tokens, " status {status}");
            }
            if port != 862 {
                let _ = write!(tokens, " port {port}");
            }
            Some(sd_tp(
                Protocol::Twamp,
                tokens,
                Vec::new(),
                TransportProto::Tcp,
            ))
        }
        112 if payload[0] == 5
            && matches!(payload[1], 0x40 | 0x60)
            && payload.get(2..12) == Some(&[0u8; 10])
            && payload.get(48..64) == Some(&[0u8; 16])
            && payload.get(76..112) == Some(&[0u8; 36]) =>
        {
            let port = be_u16(payload, 14);
            let pad = be_u32(payload, 64);
            let ts = be_u64(payload, 68);
            let mut tokens = String::from("twamp requestsession");
            if port != 862 {
                let _ = write!(tokens, " port {port}");
            }
            if pad != 27 {
                let _ = write!(tokens, " padding {pad}");
            }
            if ts != 0 {
                let _ = write!(tokens, " timestamp 0x{ts:016x}");
            }
            Some(sd_tp(
                Protocol::Twamp,
                tokens,
                Vec::new(),
                TransportProto::Tcp,
            ))
        }
        32 if payload[0] == 2 && payload.get(1..32) == Some(&[0u8; 31]) => Some(sd_tp(
            Protocol::Twamp,
            String::from("twamp startsessions"),
            Vec::new(),
            TransportProto::Tcp,
        )),
        32 if payload[0] == 3
            && payload.get(2..4) == Some(&[0, 0])
            && payload.get(8..32) == Some(&[0u8; 24]) =>
        {
            let status = payload[1];
            let count = be_u32(payload, 4);
            let mut tokens = String::from("twamp stopsessions");
            if status != 0 {
                let _ = write!(tokens, " status {status}");
            }
            if count != 1 {
                let _ = write!(tokens, " count {count}");
            }
            Some(sd_tp(
                Protocol::Twamp,
                tokens,
                Vec::new(),
                TransportProto::Tcp,
            ))
        }
        32 if payload.get(1..32) == Some(&[0u8; 31]) => {
            let status = payload[0];
            let mut tokens = String::from("twamp startack");
            if status != 0 {
                let _ = write!(tokens, " status {status}");
            }
            Some(sd_tp(
                Protocol::Twamp,
                tokens,
                Vec::new(),
                TransportProto::Tcp,
            ))
        }
        _ => None,
    }
}

/// Formats `bytes` as lowercase hexadecimal without separators.
fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Parses an optional RFC 8972 STAMP TLV starting at the start of `tlv_tail`, returning the
/// trailing padding/residual slice when valid.
fn try_parse_stamp_tlv<'a>(tokens: &mut String, ssid: u16, tlv_tail: &'a [u8]) -> Option<&'a [u8]> {
    if tlv_tail.len() < 4 {
        return None;
    }
    let flags = tlv_tail[0];
    let tlv_type = tlv_tail[1];
    let tlv_len = usize::from(be_u16(tlv_tail, 2));
    if flags == 0 && tlv_type == 0 && ssid == 0 {
        return None;
    }
    let end = 4usize.checked_add(tlv_len)?;
    if end > tlv_tail.len() {
        return None;
    }
    let val = &tlv_tail[4..end];
    if tlv_flags_nonzero(flags) {
        let _ = write!(tokens, " tlvflags {flags}");
    }
    let _ = write!(tokens, " tlvtype {tlv_type}");
    if !val.is_empty() {
        let _ = write!(tokens, " tlvvalue \"{}\"", encode_hex_lower(val));
    }
    Some(&tlv_tail[end..])
}

/// Returns `true` when RFC 8972 TLV flags are non-zero.
const fn tlv_flags_nonzero(flags: u8) -> bool {
    flags != 0
}

/// Splits a trailing slice after a STAMP header/TLV into optional `padding <u16>` and residual bytes.
fn encode_twamp_tail(tokens: &mut String, tail: &[u8]) -> Vec<u8> {
    if !tail.is_empty() && tail.len() <= usize::from(u16::MAX) && tail.iter().all(|&b| b == 0) {
        let _ = write!(tokens, " padding {}", tail.len());
        Vec::new()
    } else {
        tail.to_vec()
    }
}

/// Dissects a UDP port `862` TWAMP-Test or RFC 8762 STAMP packet.
fn dissect_twamp_test(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 14 {
        return None;
    }

    let is_reflector = payload.len() >= 41
        && payload.get(38..40) == Some(&[0u8; 2])
        && payload[40] != 0
        && payload.get(36..38) != Some(&[0u8; 2])
        && (payload.get(14..16) == Some(&[0u8; 2])
            || (payload.len() >= 44 && payload.get(41..44) == Some(&[0u8; 3])))
        && be_u32(payload, 0) == be_u32(payload, 24)
        && be_u64(payload, 4) == be_u64(payload, 16)
        && be_u64(payload, 4) == be_u64(payload, 28)
        && be_u16(payload, 12) == be_u16(payload, 36);

    if is_reflector {
        let seq = be_u32(payload, 0);
        let ts = be_u64(payload, 4);
        let err_est = be_u16(payload, 12);
        let ssid = be_u16(payload, 14);
        let sender_ttl = payload[40];
        let tail = &payload[41..];
        let mut tokens = String::from("twamp reflector");
        if seq != 1 {
            let _ = write!(tokens, " seqnum {seq}");
        }
        if ts != 0 {
            let _ = write!(tokens, " timestamp 0x{ts:016x}");
        }
        if err_est != 0x8001 {
            let _ = write!(tokens, " errorestimate 0x{err_est:04x}");
        }
        if sender_ttl != 255 {
            let _ = write!(tokens, " senderttl {sender_ttl}");
        }
        if tail.len() >= 3 && tail[0..3] == [0u8; 3] {
            let after_base = &tail[3..];
            if after_base.is_empty() {
                tokens.push_str(" stamp");
                if ssid != 0 {
                    let _ = write!(tokens, " ssid {ssid}");
                }
                return Some(sd(Protocol::Twamp, tokens, Vec::new()));
            }
            if let Some(after_tlv) = try_parse_stamp_tlv(&mut tokens.clone(), ssid, after_base) {
                let _ = after_tlv;
                tokens.push_str(" stamp");
                if ssid != 0 {
                    let _ = write!(tokens, " ssid {ssid}");
                }
                let rem = try_parse_stamp_tlv(&mut tokens, ssid, after_base)?;
                let residual = encode_twamp_tail(&mut tokens, rem);
                return Some(sd(Protocol::Twamp, tokens, residual));
            }
            if ssid != 0 {
                tokens.push_str(" stamp");
                let _ = write!(tokens, " ssid {ssid}");
                let residual = encode_twamp_tail(&mut tokens, after_base);
                return Some(sd(Protocol::Twamp, tokens, residual));
            }
        }
        let residual = encode_twamp_tail(&mut tokens, tail);
        return Some(sd(Protocol::Twamp, tokens, residual));
    }

    let seq = be_u32(payload, 0);
    let ts = be_u64(payload, 4);
    let err_est = be_u16(payload, 12);
    let tail = &payload[14..];

    let mut tokens = String::from("twamp");
    if seq != 1 {
        let _ = write!(tokens, " seqnum {seq}");
    }
    if ts != 0 {
        let _ = write!(tokens, " timestamp 0x{ts:016x}");
    }
    if err_est != 0x8001 {
        let _ = write!(tokens, " errorestimate 0x{err_est:04x}");
    }

    if payload.len() >= 44 && payload.get(16..44) == Some(&[0u8; 28]) {
        let ssid = be_u16(payload, 14);
        let after_base = &payload[44..];
        if after_base.is_empty() {
            tokens.push_str(" stamp");
            if ssid != 0 {
                let _ = write!(tokens, " ssid {ssid}");
            }
            return Some(sd(Protocol::Twamp, tokens, Vec::new()));
        }
        if let Some(after_tlv) = try_parse_stamp_tlv(&mut tokens.clone(), ssid, after_base) {
            let _ = after_tlv;
            tokens.push_str(" stamp");
            if ssid != 0 {
                let _ = write!(tokens, " ssid {ssid}");
            }
            let rem = try_parse_stamp_tlv(&mut tokens, ssid, after_base)?;
            let residual = encode_twamp_tail(&mut tokens, rem);
            return Some(sd(Protocol::Twamp, tokens, residual));
        }
        if ssid != 0 {
            tokens.push_str(" stamp");
            let _ = write!(tokens, " ssid {ssid}");
            let residual = encode_twamp_tail(&mut tokens, after_base);
            return Some(sd(Protocol::Twamp, tokens, residual));
        }
    }

    let residual = if tail.len() == 27 && tail.iter().all(|&b| b == 0) {
        Vec::new()
    } else if tail.len() <= usize::from(u16::MAX) && tail.iter().all(|&b| b == 0) {
        let _ = write!(tokens, " padding {}", tail.len());
        Vec::new()
    } else {
        tail.to_vec()
    };

    Some(sd(Protocol::Twamp, tokens, residual))
}
