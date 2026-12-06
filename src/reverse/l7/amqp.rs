//! Advanced Message Queuing Protocol (AMQP 0-9-1 and AMQP 1.0) PCAP-to-`.frasm` decompiler.
//!
//! This module implements fuzz-safe wire-to-AST dissection for `amqp` 0-9-1 and AMQP 1.0 frames
//! over TCP and SCTP (ports `5672`, `5671`, `15672`, and custom ports matching `AMQP\x00\x00\x09\x01`,
//! `AMQP\x00\x01\x00\x00`, the 8-byte AMQP 1.0 empty heartbeat `[0, 0, 0, 8, 2, 0, 0, 0]`, or
//! `0xCE`-terminated 0-9-1 method/heartbeat frames).

use alloc::format;
use alloc::string::String;

use crate::ast::{Protocol, TransportProto};
use crate::reverse::ProtocolDissection;

use super::quote_raw_str;

/// Checks whether `s` contains no control characters so it can safely be emitted as a quoted field.
fn is_printable_amqp_str(s: &str) -> bool {
    s.chars().all(|c| !c.is_control())
}

/// Parses an AMQP 0-9-1 1-byte length-prefixed `shortstr`.
fn parse_amqp_shortstr(input: &[u8]) -> Option<(&str, &[u8])> {
    let len = *input.first()? as usize;
    if input.len() < 1 + len {
        return None;
    }
    let s = core::str::from_utf8(&input[1..1 + len]).ok()?;
    if !is_printable_amqp_str(s) {
        return None;
    }
    Some((s, &input[1 + len..]))
}

/// Dissects an `amqp` 0-9-1 or AMQP 1.0 protocol header, heartbeat, or method frame over TCP or SCTP.
pub(crate) fn dissect_amqp(
    transport: TransportProto,
    _src_port: u16,
    _dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    if payload.is_empty() || !(transport == TransportProto::Tcp || transport.is_universal_carrier())
    {
        return None;
    }

    if let Some(rem) = payload.strip_prefix(b"AMQP\x00\x00\x09\x01") {
        return Some(ProtocolDissection {
            protocol: Protocol::Amqp,
            tokens: String::from("amqp protocolheader"),
            residual_payload: rem.to_vec(),
            explicit_transport: None,
        });
    }

    if let Some(rem) = payload.strip_prefix(b"AMQP\x00\x01\x00\x00") {
        return Some(ProtocolDissection {
            protocol: Protocol::Amqp,
            tokens: String::from("amqp version 1"),
            residual_payload: rem.to_vec(),
            explicit_transport: None,
        });
    }

    if let Some(rem) = payload.strip_prefix(&[0x00, 0x00, 0x00, 0x08, 0x02, 0x00, 0x00, 0x00]) {
        return Some(ProtocolDissection {
            protocol: Protocol::Amqp,
            tokens: String::from("amqp version 1 heartbeat"),
            residual_payload: rem.to_vec(),
            explicit_transport: None,
        });
    }

    if payload.len() < 8 {
        return None;
    }
    let ftype = payload[0];
    let channel = u16::from_be_bytes([payload[1], payload[2]]);
    let size = u32::from_be_bytes([payload[3], payload[4], payload[5], payload[6]]) as usize;
    let body_end = 7usize.checked_add(size)?;
    let frame_end = body_end.checked_add(1)?;
    if payload.len() != frame_end || payload[body_end] != 0xCE {
        return None;
    }
    let body = &payload[7..body_end];

    if ftype == 8 {
        let mut tokens = String::from("amqp heartbeat");
        if channel != 0 {
            tokens.push_str(&format!(" channel {channel}"));
        }
        return Some(ProtocolDissection {
            protocol: Protocol::Amqp,
            tokens,
            residual_payload: body.to_vec(),
            explicit_transport: None,
        });
    }

    if ftype != 1 || body.len() < 4 {
        return None;
    }
    let class_id = u16::from_be_bytes([body[0], body[1]]);
    let method_id = u16::from_be_bytes([body[2], body[3]]);
    let args = &body[4..];
    let mut tokens = String::from("amqp");
    let residual: &[u8];

    match (class_id, method_id) {
        (10, 10) => {
            let fixed = b"\x00\x09\x00\x00\x00\x00\x00\x00\x00\x05PLAIN\x00\x00\x00\x05en_US";
            let rem = args.strip_prefix(fixed.as_slice())?;
            tokens.push_str(" connectionstart");
            if channel != 0 {
                tokens.push_str(&format!(" channel {channel}"));
            }
            residual = rem;
        }
        (20, 10) => {
            if args.first() != Some(&0) {
                return None;
            }
            tokens.push_str(" channelopen");
            if channel != 1 {
                tokens.push_str(&format!(" channel {channel}"));
            }
            let after_zero = &args[1..];
            if let Some((ex, after_ex)) = parse_amqp_shortstr(after_zero)
                && let Some((rk, after_rk)) = parse_amqp_shortstr(after_ex)
                && (!ex.is_empty() || !rk.is_empty())
            {
                if !ex.is_empty() {
                    tokens.push_str(&format!(" exchange \"{}\"", quote_raw_str(ex)));
                }
                if !rk.is_empty() {
                    tokens.push_str(&format!(" routingkey \"{}\"", quote_raw_str(rk)));
                }
                residual = after_rk;
            } else {
                residual = after_zero;
            }
        }
        (60, 40) => {
            if args.len() < 3 || &args[0..2] != b"\x00\x00" {
                return None;
            }
            tokens.push_str(" basicpublish");
            if channel != 1 {
                tokens.push_str(&format!(" channel {channel}"));
            }
            let (ex, after_ex) = parse_amqp_shortstr(&args[2..])?;
            let (rk, after_rk) = parse_amqp_shortstr(after_ex)?;
            if after_rk.first() != Some(&0) {
                return None;
            }
            if !ex.is_empty() {
                tokens.push_str(&format!(" exchange \"{}\"", quote_raw_str(ex)));
            }
            if !rk.is_empty() {
                tokens.push_str(&format!(" routingkey \"{}\"", quote_raw_str(rk)));
            }
            residual = &after_rk[1..];
        }
        (60, 60) => {
            let prefix = b"\x04ctag\x00\x00\x00\x00\x00\x00\x00\x01\x00";
            let after_prefix = args.strip_prefix(prefix.as_slice())?;
            tokens.push_str(" basicdeliver");
            if channel != 1 {
                tokens.push_str(&format!(" channel {channel}"));
            }
            let (ex, after_ex) = parse_amqp_shortstr(after_prefix)?;
            let (rk, after_rk) = parse_amqp_shortstr(after_ex)?;
            if !ex.is_empty() {
                tokens.push_str(&format!(" exchange \"{}\"", quote_raw_str(ex)));
            }
            if !rk.is_empty() {
                tokens.push_str(&format!(" routingkey \"{}\"", quote_raw_str(rk)));
            }
            residual = after_rk;
        }
        _ => return None,
    }

    Some(ProtocolDissection {
        protocol: Protocol::Amqp,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
