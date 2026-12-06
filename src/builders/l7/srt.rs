//! Secure Reliable Transport (SRT) Layer 7 wire payload builder.
//!
//! This module serializes [`SrtSpec`] into SRT UDP packets targeting port `4200`. Zero-argument
//! `srt` emits an HSv5 `HANDSHAKE` control packet (`0x8000` with `0x4A17` magic) so Wireshark's
//! UDP heuristic attaches cleanly, alongside optional `HSREQ` and 32-bit word-swapped `SID`
//! (`StreamID`) extensions, `DATA` frames, and `ACK` / `NAK` / `KEEPALIVE` / `SHUTDOWN` control
//! packets.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::*;
use crate::builders::WireContext;

/// Appends the SRT HSv5 `HSREQ` (`0x0001`) + word-swapped `SID` (`0x0005`) handshake extensions.
fn push_srt_stream_id_exts(out: &mut Vec<u8>, raw_sid: &str) {
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&3u16.to_be_bytes());
    out.extend_from_slice(&0x0001_0402u32.to_be_bytes());
    out.extend_from_slice(&0x0000_00BFu32.to_be_bytes());
    out.extend_from_slice(&0x0078_0078u32.to_be_bytes());

    let decoded = crate::parser::unescape_string(raw_sid).unwrap_or_else(|_| String::from(raw_sid));
    let raw_bytes = decoded.as_bytes();
    let trimmed = &raw_bytes[..raw_bytes.len().min(512)];
    let words = trimmed.len().div_ceil(4).max(1);
    let mut padded = Vec::with_capacity(words * 4);
    padded.extend_from_slice(trimmed);
    padded.resize(words * 4, 0);

    out.extend_from_slice(&5u16.to_be_bytes());
    out.extend_from_slice(&(words as u16).to_be_bytes());
    for chunk in padded.as_chunks::<4>().0 {
        out.extend_from_slice(&[chunk[3], chunk[2], chunk[1], chunk[0]]);
    }
}

/// Builds an SRT UDP packet payload from `spec` and optional `payload_bytes`.
pub fn build_srt_payload(_ctx: &WireContext, spec: &SrtSpec<'_>, payload_bytes: &[u8]) -> Vec<u8> {
    let ts = spec.ts.unwrap_or(1000);
    let mut out = Vec::with_capacity(96);

    if spec.is_data {
        let seq = spec.seq_num.unwrap_or(1) & 0x7FFF_FFFF;
        let sock = spec.sock_id.unwrap_or(1);
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&0xC000_0001u32.to_be_bytes());
        out.extend_from_slice(&ts.to_be_bytes());
        out.extend_from_slice(&sock.to_be_bytes());
        if payload_bytes.is_empty() {
            out.extend_from_slice(b"SRT");
        } else {
            out.extend_from_slice(payload_bytes);
        }
    } else if spec.is_ack {
        let ack_seq = spec.seq_num.unwrap_or(1);
        let sock = spec.sock_id.unwrap_or(1);
        out.extend_from_slice(&0x8002u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&ack_seq.to_be_bytes());
        out.extend_from_slice(&ts.to_be_bytes());
        out.extend_from_slice(&sock.to_be_bytes());
        out.extend_from_slice(&ack_seq.to_be_bytes());
        out.extend_from_slice(payload_bytes);
    } else if spec.is_nak {
        let loss_seq = spec.seq_num.unwrap_or(1);
        let sock = spec.sock_id.unwrap_or(1);
        out.extend_from_slice(&0x8003u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&ts.to_be_bytes());
        out.extend_from_slice(&sock.to_be_bytes());
        out.extend_from_slice(&loss_seq.to_be_bytes());
        out.extend_from_slice(payload_bytes);
    } else if spec.is_keepalive {
        let sock = spec.sock_id.unwrap_or(1);
        out.extend_from_slice(&0x8001u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&ts.to_be_bytes());
        out.extend_from_slice(&sock.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(payload_bytes);
    } else if spec.is_shutdown {
        let sock = spec.sock_id.unwrap_or(1);
        out.extend_from_slice(&0x8005u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&ts.to_be_bytes());
        out.extend_from_slice(&sock.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(payload_bytes);
    } else {
        let _ = spec.is_handshake;
        let isn = spec.seq_num.unwrap_or(1000);
        let src_sock = spec.sock_id.unwrap_or(1);
        out.extend_from_slice(&0x8000u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&ts.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&5u32.to_be_bytes());
        out.extend_from_slice(&0x0000_4A17u32.to_be_bytes());
        out.extend_from_slice(&isn.to_be_bytes());
        out.extend_from_slice(&1500u32.to_be_bytes());
        out.extend_from_slice(&8192u32.to_be_bytes());
        out.extend_from_slice(&(-1i32).to_be_bytes());
        out.extend_from_slice(&src_sock.to_be_bytes());
        out.extend_from_slice(&0x1234_5678u32.to_be_bytes());
        out.extend_from_slice(&[0x7F, 0x00, 0x00, 0x01]);
        out.extend_from_slice(&[0u8; 12]);
        if let Some(sid) = spec.stream_id {
            push_srt_stream_id_exts(&mut out, sid);
        }
        out.extend_from_slice(payload_bytes);
    }

    out
}
