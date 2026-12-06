//! Unitronics PCOM/TCP (`pcom`) Layer 7 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe reverse dissector for Unitronics PCOM/TCP frames over TCP
//! port `20256` and universal L4 transport carriers. It validates the 6-byte PCOM/TCP header,
//! dissects both ASCII (`101`, `/<unit><cmd><csum>\r`) and Binary (`102`, `/_OPLC` 24-byte header
//! with data, two's-complement footer, and `\`) frames, and restores `transid`, `unitid`, `command`,
//! and residual payloads while eliding defaults for exact 1:1 roundtrip output.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::{Protocol, TransportProto};
use crate::builders::l7::pcom::{
    DEFAULT_ASCII_CMD, DEFAULT_BINARY_CMD, DEFAULT_TRANS_ID, DEFAULT_UNIT_ID, PCOM_BINARY_STX,
    PCOM_MODE_ASCII, PCOM_MODE_BINARY, pcom_twos_complement_csum,
};
use crate::reverse::{ProtocolDissection, sd_tp};

/// Reads a checked little-endian `u16` at `offset` within `buf`.
fn checked_le_u16(buf: &[u8], offset: usize) -> Option<u16> {
    let b = buf.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

/// Dissects a Unitronics PCOM/TCP payload into canonical `.frasm` tokens.
pub(crate) fn dissect_pcom(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    let explicit_transport = if transport.is_universal_carrier() {
        Some(transport)
    } else if transport == TransportProto::Tcp {
        None
    } else {
        return None;
    };

    if src_port != 20256 && dst_port != 20256 && !transport.is_universal_carrier() {
        return None;
    }

    if payload.len() < 12 || payload[3] != 0x00 {
        return None;
    }
    let trans_id = checked_le_u16(payload, 0)?;
    let mode = payload[2];
    let pcom_len = usize::from(checked_le_u16(payload, 4)?);
    let body_end = 6usize.checked_add(pcom_len)?;
    let body = payload.get(6..body_end)?;

    let mut tokens = String::from("pcom");
    let unit_id: u8;

    let residual: Vec<u8> = match mode {
        PCOM_MODE_ASCII => {
            if body.len() < 6 || body[0] != b'/' || *body.last()? != b'\r' {
                return None;
            }
            let unit_hex = core::str::from_utf8(body.get(1..3)?).ok()?;
            unit_id = u8::from_str_radix(unit_hex, 16).ok()?;
            let csum_hex = core::str::from_utf8(body.get(body.len() - 3..body.len() - 1)?).ok()?;
            let expected_csum = u8::from_str_radix(csum_hex, 16).ok()?;
            let inner_without_csum = body.get(1..body.len() - 3)?;
            let actual_csum = inner_without_csum
                .iter()
                .fold(0u8, |acc, &b| acc.wrapping_add(b));
            if actual_csum != expected_csum {
                return None;
            }
            let cmd = core::str::from_utf8(body.get(3..body.len() - 3)?).ok()?;

            if trans_id != DEFAULT_TRANS_ID {
                let _ = write!(tokens, " transid {}", trans_id);
            }
            if unit_id != DEFAULT_UNIT_ID {
                let _ = write!(tokens, " unitid {}", unit_id);
            }
            if cmd != DEFAULT_ASCII_CMD {
                super::push_str_mod(&mut tokens, "command", cmd);
            }
            payload.get(body_end..)?.to_vec()
        }
        PCOM_MODE_BINARY => {
            if body.len() < 27 || body.get(..6)? != PCOM_BINARY_STX {
                return None;
            }
            unit_id = body[6];
            let cmd_byte = body[12];
            let data_len = usize::from(checked_le_u16(body, 20)?);
            let hdr_csum = checked_le_u16(body, 22)?;
            if hdr_csum != pcom_twos_complement_csum(body.get(..22)?) {
                return None;
            }
            let data_end = 24usize.checked_add(data_len)?;
            if data_end.checked_add(3)? != body.len() || body[body.len() - 1] != b'\\' {
                return None;
            }
            let data = body.get(24..data_end)?;
            let footer_csum = checked_le_u16(body, data_end)?;
            if footer_csum != pcom_twos_complement_csum(data) {
                return None;
            }

            tokens.push_str(" binary");
            if trans_id != DEFAULT_TRANS_ID {
                let _ = write!(tokens, " transid {}", trans_id);
            }
            if unit_id != DEFAULT_UNIT_ID {
                let _ = write!(tokens, " unitid {}", unit_id);
            }
            if cmd_byte != DEFAULT_BINARY_CMD {
                let cmd_hex = alloc::format!("{:02x}", cmd_byte);
                super::push_str_mod(&mut tokens, "command", &cmd_hex);
            }
            data.to_vec()
        }
        _ => return None,
    };

    Some(sd_tp(Protocol::Pcom, tokens, residual, explicit_transport))
}
