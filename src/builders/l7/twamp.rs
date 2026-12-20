//! Two-Way Active Measurement Protocol (`twamp`, RFC 5357) Layer 7 wire packet builder.
//!
//! This module synthesizes deterministic on-the-wire RFC 5357 Two-Way Active Measurement Protocol
//! packets across both UDP port `862` (`TWAMP-Test` unauthenticated Session-Sender and
//! Session-Reflector measurement packets) and TCP port `862` (`TWAMP-Control` session signaling:
//! `Server-Greeting`, `Set-Up-Response`, `Server-Start`, `Request-TW-Session`, `Accept-Session`,
//! `Start-Sessions`, `Start-Ack`, and `Stop-Sessions`). When optional fields in [`TwampSpec`] are
//! omitted, compliant RFC 5357 defaults are automatically populated.
//!
//! Canonical `.frasm` syntax:
//! `a -> b twamp [sender | reflector | stamp | greeting | setupresponse | serverstart | requestsession | acceptsession | startsessions | startack | stopsessions | msgtype <str>] [seqnum <u32>] [timestamp <u64>] [errorestimate <u16>] [senderttl <u8>] [mode <u32>] [count <u32>] [status <u8>] [port <u16>] [padding <u16>] [ssid <u16>] [tlvtype <u8>] [tlvflags <u8>] [tlvvalue <hex>] [transport tcp]`

use alloc::vec::Vec;
use core::net::IpAddr;

use crate::ast::*;
use crate::builders::WireContext;

/// Encodes an `IpAddr` into the 16-byte TWAMP-Control address field (IPv4 in first 4 bytes + 12 zero bytes, or 16-byte IPv6).
fn push_twamp_addr(out: &mut Vec<u8>, ip: IpAddr) {
    match ip {
        IpAddr::V4(v4) => {
            out.extend_from_slice(&v4.octets());
            out.extend_from_slice(&[0u8; 12]);
        }
        IpAddr::V6(v6) => {
            out.extend_from_slice(&v6.octets());
        }
    }
}

/// Builds a TWAMP-Control message payload for TCP port `862`.
fn build_twamp_control_payload(ctx: &WireContext, spec: &TwampSpec, mtype: &str) -> Vec<u8> {
    let mode = spec.mode.unwrap_or(1);
    let status = spec.status.unwrap_or(0);
    let timestamp = spec.timestamp.unwrap_or(0);
    let port = spec.port.unwrap_or(862);
    let padding = u32::from(spec.padding.unwrap_or(27));

    match mtype {
        "SETUPRESPONSE" => {
            let mut packet = Vec::with_capacity(164);
            packet.extend_from_slice(&mode.to_be_bytes());
            packet.resize(164, 0);
            packet
        }
        "SERVERSTART" => {
            let mut packet = Vec::with_capacity(48);
            packet.extend_from_slice(&[0u8; 15]);
            packet.push(status);
            packet.extend_from_slice(&[0u8; 16]); // Server-IV
            packet.extend_from_slice(&timestamp.to_be_bytes());
            packet.extend_from_slice(&[0u8; 8]); // MBZ
            packet
        }
        "REQUESTSESSION" => {
            let ipvn = if ctx.src_ip.is_ipv6() || ctx.dst_ip.is_ipv6() {
                0x60u8
            } else {
                0x40u8
            };
            let mut packet = Vec::with_capacity(112);
            packet.push(5); // Command: Request-TW-Session (5)
            packet.push(ipvn);
            packet.extend_from_slice(&[0u8; 2]); // Conf-Sender, Conf-Receiver
            packet.extend_from_slice(&0u32.to_be_bytes()); // Number of Schedule Slots
            packet.extend_from_slice(&0u32.to_be_bytes()); // Number of Packets
            packet.extend_from_slice(&ctx.src_port.to_be_bytes()); // Sender Port
            packet.extend_from_slice(&port.to_be_bytes()); // Receiver Port
            push_twamp_addr(&mut packet, ctx.src_ip);
            push_twamp_addr(&mut packet, ctx.dst_ip);
            packet.extend_from_slice(&[0u8; 16]); // SID
            packet.extend_from_slice(&padding.to_be_bytes());
            packet.extend_from_slice(&timestamp.to_be_bytes()); // Start Time
            packet.extend_from_slice(&0u64.to_be_bytes()); // Timeout
            packet.extend_from_slice(&0u32.to_be_bytes()); // Type-P Descriptor
            packet.extend_from_slice(&[0u8; 8]); // MBZ
            packet.extend_from_slice(&[0u8; 16]); // HMAC
            packet
        }
        "ACCEPTSESSION" => {
            let mut packet = Vec::with_capacity(48);
            packet.push(status);
            packet.push(0); // MBZ
            packet.extend_from_slice(&port.to_be_bytes());
            packet.extend_from_slice(&[0u8; 16]); // SID
            packet.extend_from_slice(&[0u8; 12]); // MBZ
            packet.extend_from_slice(&[0u8; 16]); // HMAC
            packet
        }
        "STARTSESSIONS" => {
            let mut packet = Vec::with_capacity(32);
            packet.push(2); // Command: Start-Sessions (2)
            packet.resize(32, 0);
            packet
        }
        "STARTACK" => {
            let mut packet = Vec::with_capacity(32);
            packet.push(status);
            packet.resize(32, 0);
            packet
        }
        "STOPSESSIONS" => {
            let count = spec.count.unwrap_or(1);
            let mut packet = Vec::with_capacity(32);
            packet.push(3); // Command: Stop-Sessions (3)
            packet.push(status);
            packet.extend_from_slice(&[0u8; 2]); // MBZ
            packet.extend_from_slice(&count.to_be_bytes());
            packet.resize(32, 0);
            packet
        }
        _ => {
            // Server-Greeting (64 bytes, default on TCP)
            let count = spec.count.unwrap_or(1024);
            let mut packet = Vec::with_capacity(64);
            packet.extend_from_slice(&[0u8; 12]); // Unused
            packet.extend_from_slice(&mode.to_be_bytes());
            packet.extend_from_slice(&[0u8; 16]); // Challenge
            packet.extend_from_slice(&[0u8; 16]); // Salt
            packet.extend_from_slice(&count.to_be_bytes());
            packet.extend_from_slice(&[0u8; 12]); // MBZ
            packet
        }
    }
}

/// Builds an RFC 5357 TWAMP / RFC 8762 & RFC 8972 STAMP (`twamp`) payload.
///
/// Syntax mapping: `twamp [sender | reflector | stamp | greeting | setupresponse | serverstart | requestsession | acceptsession | startsessions | startack | stopsessions | msgtype <str>] [seqnum <u32>] [timestamp <u64>] [errorestimate <u16>] [senderttl <u8>] [mode <u32>] [count <u32>] [status <u8>] [port <u16>] [padding <u16>] [ssid <u16>] [tlvtype <u8>] [tlvflags <u8>] [tlvvalue <hex>] [transport tcp]`
#[doc(alias = "TWAMP")]
#[doc(alias = "STAMP")]
#[doc(alias = "RFC5357")]
#[doc(alias = "RFC8762")]
#[doc(alias = "RFC8972")]
pub fn build_twamp_payload(ctx: &WireContext, spec: &TwampSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let is_tcp = ctx.transport == Some(TransportProto::Tcp);
    let default_type = if is_tcp { "greeting" } else { "sender" };
    let mtype = spec
        .msg_type
        .unwrap_or(default_type)
        .to_ascii_uppercase()
        .replace(['_', '-'], "");

    if is_tcp {
        let mut packet = build_twamp_control_payload(ctx, spec, mtype.as_str());
        if !payload_bytes.is_empty() {
            packet.extend_from_slice(payload_bytes);
        }
        return packet;
    }

    let seq = spec.seq_num.unwrap_or(1);
    let timestamp = spec.timestamp.unwrap_or(0);
    let err_est = spec.error_estimate.unwrap_or(0x8001);
    let is_stamp = spec.stamp
        || mtype == "STAMP"
        || spec.ssid.is_some()
        || spec.tlv_type.is_some()
        || spec.tlv_flags.is_some()
        || spec.tlv_value.is_some();

    if mtype == "REFLECTOR" {
        let sender_ttl = spec.sender_ttl.unwrap_or(255);
        let mut packet = Vec::with_capacity(44 + payload_bytes.len());
        packet.extend_from_slice(&seq.to_be_bytes());
        packet.extend_from_slice(&timestamp.to_be_bytes());
        packet.extend_from_slice(&err_est.to_be_bytes());
        if is_stamp {
            packet.extend_from_slice(&spec.ssid.unwrap_or(0).to_be_bytes());
        } else {
            packet.extend_from_slice(&[0u8; 2]); // MBZ
        }
        packet.extend_from_slice(&timestamp.to_be_bytes()); // Receive Timestamp
        packet.extend_from_slice(&seq.to_be_bytes()); // Sender Sequence Number
        packet.extend_from_slice(&timestamp.to_be_bytes()); // Sender Timestamp
        packet.extend_from_slice(&err_est.to_be_bytes()); // Sender Error Estimate
        packet.extend_from_slice(&[0u8; 2]); // MBZ
        packet.push(sender_ttl);
        if is_stamp {
            packet.extend_from_slice(&[0u8; 3]); // MBZ to reach STAMP TLV offset 44
            append_stamp_tlv_tail(&mut packet, spec, payload_bytes);
        } else if !payload_bytes.is_empty() {
            packet.extend_from_slice(payload_bytes);
        } else if let Some(pad) = spec.padding
            && pad > 0
        {
            packet.resize(packet.len() + usize::from(pad), 0);
        }
        return packet;
    }

    if is_stamp {
        // RFC 8762 STAMP Session-Sender 44-byte base header + optional RFC 8972 TLV at offset 44.
        let mut packet = Vec::with_capacity(44 + payload_bytes.len());
        packet.extend_from_slice(&seq.to_be_bytes());
        packet.extend_from_slice(&timestamp.to_be_bytes());
        packet.extend_from_slice(&err_est.to_be_bytes());
        packet.extend_from_slice(&spec.ssid.unwrap_or(0).to_be_bytes());
        packet.extend_from_slice(&[0u8; 28]); // MBZ (bytes 16..44)
        append_stamp_tlv_tail(&mut packet, spec, payload_bytes);
        return packet;
    }

    // TWAMP-Test Session-Sender (14-byte header + padding or payload)
    let mut packet = Vec::with_capacity(14 + payload_bytes.len().max(27));
    packet.extend_from_slice(&seq.to_be_bytes());
    packet.extend_from_slice(&timestamp.to_be_bytes());
    packet.extend_from_slice(&err_est.to_be_bytes());
    if !payload_bytes.is_empty() {
        packet.extend_from_slice(payload_bytes);
        if let Some(pad) = spec.padding
            && pad > 0
        {
            packet.resize(packet.len() + usize::from(pad), 0);
        }
    } else {
        let pad_len = usize::from(spec.padding.unwrap_or(27));
        packet.resize(packet.len() + pad_len, 0);
    }
    packet
}

/// Appends an optional RFC 8972 STAMP TLV at offset 44 followed by residual payload or padding.
fn append_stamp_tlv_tail(packet: &mut Vec<u8>, spec: &TwampSpec, payload_bytes: &[u8]) {
    if spec.tlv_type.is_some() || spec.tlv_flags.is_some() || spec.tlv_value.is_some() {
        let flags = spec.tlv_flags.unwrap_or(0);
        let tlv_type = spec.tlv_type.unwrap_or(1);
        let value = spec.tlv_value.as_deref().unwrap_or(&[]);
        let tlv_len = value.len().min(usize::from(u16::MAX));
        packet.push(flags);
        packet.push(tlv_type);
        packet.extend_from_slice(&(tlv_len as u16).to_be_bytes());
        packet.extend_from_slice(&value[..tlv_len]);
    }
    if !payload_bytes.is_empty() {
        packet.extend_from_slice(payload_bytes);
    }
    if let Some(pad) = spec.padding
        && pad > 0
    {
        packet.resize(packet.len() + usize::from(pad), 0);
    }
}
