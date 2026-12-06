//! Unitronics PCOM/TCP (`pcom`) Layer 7 wire packet builder.
//!
//! This module synthesizes deterministic on-the-wire Unitronics PCOM/TCP frames over TCP port
//! `20256` from [`PcomSpec`]. Each frame begins with the 6-byte PCOM/TCP header (`trans_id` LE,
//! mode `101` ASCII or `102` Binary, reserved `0x00`, body length LE) followed either by a
//! STX/checksum-framed ASCII command (`/<unit_id><cmd><csum>\r`) or a 24-byte `/_OPLC` Binary
//! header + payload + two's-complement checksum footer + `\`.
//!
//! Canonical `.frasm` syntax:
//! `a -> b pcom [ascii|binary] [transid <u16>] [unitid <u8>] [command <str>]`

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::PcomSpec;
use crate::builders::WireContext;

/// PCOM/TCP ASCII framing protocol identifier (`101`).
pub(crate) const PCOM_MODE_ASCII: u8 = 101;

/// PCOM/TCP Binary framing protocol identifier (`102`).
pub(crate) const PCOM_MODE_BINARY: u8 = 102;

/// Default PCOM/TCP transaction ID (`1`).
pub(crate) const DEFAULT_TRANS_ID: u16 = 1;

/// Default PCOM PLC unit ID (`0`).
pub(crate) const DEFAULT_UNIT_ID: u8 = 0;

/// Default PCOM ASCII command code (`"ID"`).
pub(crate) const DEFAULT_ASCII_CMD: &str = "ID";

/// Default PCOM Binary command byte (`0x4D`, `Read Operands Request`).
pub(crate) const DEFAULT_BINARY_CMD: u8 = 0x4D;

/// Binary PCOM STX magic prefix (`"/_OPLC"`).
pub(crate) const PCOM_BINARY_STX: &[u8; 6] = b"/_OPLC";

/// Decodes C-style escape sequences in a string field, falling back to raw text.
fn decode_str_field(s: &str) -> String {
    crate::parser::unescape_string(s).unwrap_or_else(|_| String::from(s))
}

/// Appends two uppercase ASCII hex digits for `byte` to `out`.
fn push_hex_u8_upper(out: &mut Vec<u8>, byte: u8) {
    /// Uppercase ASCII hexadecimal alphabet.
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push(HEX[usize::from(byte >> 4)]);
    out.push(HEX[usize::from(byte & 0x0F)]);
}

/// Computes PCOM two's-complement 16-bit header/footer checksum across `bytes`.
pub(crate) fn pcom_twos_complement_csum(bytes: &[u8]) -> u16 {
    let sum = bytes.iter().fold(0u16, |acc, &b| acc.wrapping_add(u16::from(b)));
    0u16.wrapping_sub(sum)
}

/// Parses a `command` specification into a Binary PCOM command byte, defaulting to `0x4D`.
fn parse_binary_cmd(raw: &str) -> u8 {
    let decoded = decode_str_field(raw);
    let trimmed = decoded.trim();
    let hex_part = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if !hex_part.is_empty()
        && hex_part.len() <= 2
        && let Ok(v) = u8::from_str_radix(hex_part, 16)
    {
        return v;
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() == 1 {
        return bytes[0];
    }
    DEFAULT_BINARY_CMD
}

/// Builds a Unitronics PCOM/TCP packet payload from [`PcomSpec`].
pub fn build_pcom_payload(ctx: &WireContext<'_>, spec: &PcomSpec<'_>, payload: &[u8]) -> Vec<u8> {
    let _ = ctx;
    let trans_id = spec.trans_id.unwrap_or(DEFAULT_TRANS_ID);
    let unit_id = spec.unit_id.unwrap_or(DEFAULT_UNIT_ID);
    let is_binary = matches!(spec.mode, Some("binary"));

    let mut body = Vec::with_capacity(32 + payload.len());
    if is_binary {
        let cmd_byte = spec.command.map_or(DEFAULT_BINARY_CMD, parse_binary_cmd);
        let data_len = u16::try_from(payload.len()).unwrap_or(u16::MAX);
        let data_slice = &payload[..usize::from(data_len)];

        body.extend_from_slice(PCOM_BINARY_STX);
        body.push(unit_id);
        body.push(0xFE);
        body.push(0x01);
        body.extend_from_slice(&[0x00, 0x00, 0x00]);
        body.push(cmd_byte);
        body.push(0x00);
        body.extend_from_slice(&[0x00; 6]);
        body.extend_from_slice(&data_len.to_le_bytes());
        let hdr_csum = pcom_twos_complement_csum(&body[..22]);
        body.extend_from_slice(&hdr_csum.to_le_bytes());

        body.extend_from_slice(data_slice);
        let footer_csum = pcom_twos_complement_csum(data_slice);
        body.extend_from_slice(&footer_csum.to_le_bytes());
        body.push(b'\\');
    } else {
        let cmd = spec
            .command
            .map(decode_str_field)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| String::from(DEFAULT_ASCII_CMD));

        body.push(b'/');
        push_hex_u8_upper(&mut body, unit_id);
        body.extend_from_slice(cmd.as_bytes());
        let csum: u8 = body[1..]
            .iter()
            .fold(0u8, |acc, &b| acc.wrapping_add(b));
        push_hex_u8_upper(&mut body, csum);
        body.push(b'\r');
    }

    let body_len = u16::try_from(body.len()).unwrap_or(u16::MAX);
    let mode_byte = if is_binary {
        PCOM_MODE_BINARY
    } else {
        PCOM_MODE_ASCII
    };

    let mut out = Vec::with_capacity(
        6 + usize::from(body_len) + if is_binary { 0 } else { payload.len() },
    );
    out.extend_from_slice(&trans_id.to_le_bytes());
    out.push(mode_byte);
    out.push(0x00);
    out.extend_from_slice(&body_len.to_le_bytes());
    out.extend_from_slice(&body[..usize::from(body_len)]);
    if !is_binary && !payload.is_empty() {
        out.extend_from_slice(payload);
    }
    out
}
