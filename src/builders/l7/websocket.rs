//! The WebSocket Protocol (RFC 6455) Layer 7 wire packet builder.
//!
//! This module synthesizes deterministic on-the-wire The WebSocket Protocol frames over TCP port 80 (ws://) or TCP port 443 (wss://).
//! The wire encoder constructs a 2-to-14-byte RFC 6455 binary frame header: Byte 0 packs 1-bit `FIN` flag, 3-bit `RSV1..3` extension bits, and 4-bit `Opcode` (`0x1` TEXT, `0x2` BINARY, `0x8` CLOSE, `0x9` PING, `0xA` PONG); Byte 1 packs 1-bit `MASK` flag and 7-bit Payload Length (with optional 16-bit or 64-bit extended length), followed by an optional 32-bit XOR `Masking-Key` and masked/unmasked application payload. When optional fields in [`WebsocketSpec`]
//! are omitted in the `.frasm` source, RFC-compliant default values are automatically populated.
//!
//! Canonical `.frasm` syntax:
//! `a -> b websocket [opcode <str>] [finbit <u8>] [maskkey <u32>] [payload <str>]`

use crate::ast::*;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Returns `true` when the WebSocket frame originates from the server side of the connection.
fn is_websocket_server_src(ctx: &WireContext) -> bool {
    let ws_port = |p: u16| matches!(p, 80 | 443 | 8080 | 8443);
    (ws_port(ctx.src_port) && !ws_port(ctx.dst_port))
        || (ctx.src_port < 1024 && ctx.dst_port >= 1024)
}

/// Builds an RFC 6455 WebSocket frame payload.
/// Syntax mapping: `websocket [opcode <str>] [finbit <u8>] [maskkey <u32>] [payload <str>]`
#[doc(alias = "WEBSOCKET")]
#[doc(alias = "WS")]
#[doc(alias = "WSS")]
#[doc(alias = "RFC6455")]
#[doc(alias = "MASK_KEY")]
pub fn build_websocket_payload(
    ctx: &WireContext,
    spec: &WebsocketSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let fin_bit = spec.fin_bit.unwrap_or(1) & 0x01;
    let opcode_norm = spec
        .opcode
        .unwrap_or("text")
        .to_ascii_uppercase()
        .replace(['_', '-'], "");
    let opcode = match opcode_norm.as_str() {
        "TEXT" => 1u8,
        "BINARY" => 2u8,
        "CLOSE" => 8u8,
        "PING" => 9u8,
        "PONG" => 10u8,
        _ => 1u8,
    };

    let b0 = (fin_bit << 7) | opcode;

    let default_payload: &[u8] = if opcode == 8 {
        &[0x03, 0xE8] // Normal closure code 1000 (RFC 6455 §7.4.1)
    } else {
        b"ping"
    };
    let content = if let Some(p) = spec.payload {
        p.as_bytes()
    } else if !payload_bytes.is_empty() {
        payload_bytes
    } else {
        default_payload
    };

    let is_unmasked_server_reply = spec.mask_key.is_none() && is_websocket_server_src(ctx);
    let mask_bit = if is_unmasked_server_reply {
        0x00u8
    } else {
        0x80u8
    };
    let mask_key = spec.mask_key.unwrap_or(0x12345678);
    let mask_bytes = mask_key.to_be_bytes();

    let mut pkt = Vec::with_capacity(14 + content.len());
    pkt.push(b0);

    let len = content.len();
    if len <= 125 {
        pkt.push(mask_bit | (len as u8));
    } else if len <= 65535 {
        pkt.push(mask_bit | 126);
        pkt.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        pkt.push(mask_bit | 127);
        pkt.extend_from_slice(&(len as u64).to_be_bytes());
    }

    if !is_unmasked_server_reply {
        pkt.extend_from_slice(&mask_bytes);
        for (i, &b) in content.iter().enumerate() {
            pkt.push(b ^ mask_bytes[i % 4]);
        }
    } else {
        pkt.extend_from_slice(content);
    }
    pkt
}
