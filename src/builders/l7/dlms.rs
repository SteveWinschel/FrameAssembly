//! DLMS/COSEM (`dlms`, IEC 62056) Layer 7 wire packet builder.
//!
//! This module synthesizes deterministic on-the-wire DLMS/COSEM WPDU packets over TCP or UDP port
//! `4059` from [`DlmsSpec`]. Each frame prepends the 8-byte WPDU wrapper (`version = 0x0001`,
//! `src_wport`, `dst_wport`, `length`) to a valid COSEM APDU (`AARQ`, `AARE`, `Get-Request-Normal`,
//! `Get-Response-Normal`, `Set-Request-Normal`, or `Action-Request-Normal`) with OBIS object
//! addressing and COSEM `Data` encoding for response or write payloads.
//!
//! Canonical `.frasm` syntax:
//! `a -> b dlms [aarq|aare|getrequest|getresponse|setrequest|actionrequest] [clientwport <u16>] [serverwport <u16>] [invokeid <u8>] [obis <str>]`

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::DlmsSpec;
use crate::builders::WireContext;

/// Default DLMS/COSEM WPDU version field (`0x0001`).
pub(crate) const DLMS_WPDU_VERSION: u16 = 0x0001;

/// Default DLMS client logical Wrapper Port (`1`).
pub(crate) const DEFAULT_CLIENT_WPORT: u16 = 1;

/// Default DLMS server logical Wrapper Port (`1`).
pub(crate) const DEFAULT_SERVER_WPORT: u16 = 1;

/// Default COSEM invoke-id-and-priority byte (`0xC1`: normal priority, confirmed).
pub(crate) const DEFAULT_INVOKE_ID: u8 = 0xC1;

/// Default OBIS logical name string (`"1.0.1.8.0.255"`, Active Energy Import).
#[allow(dead_code)]
pub(crate) const DEFAULT_OBIS_STR: &str = "1.0.1.8.0.255";

/// Default 6-octet OBIS byte sequence (`[1, 0, 1, 8, 0, 255]`).
pub(crate) const DEFAULT_OBIS_BYTES: [u8; 6] = [1, 0, 1, 8, 0, 255];

/// Canonical ACSE `AARQ` APDU establishing an LN cipherless COSEM association.
const AARQ_APDU: [u8; 31] = [
    0x60, 0x1D, 0xA1, 0x09, 0x06, 0x07, 0x60, 0x85, 0x74, 0x05, 0x08, 0x01, 0x01, 0xBE, 0x10, 0x04,
    0x0E, 0x01, 0x00, 0x00, 0x00, 0x06, 0x5F, 0x1F, 0x04, 0x00, 0x00, 0x1E, 0x1D, 0xFF, 0xFF,
];

/// Canonical ACSE `AARE` APDU accepting an LN cipherless COSEM association.
const AARE_APDU: [u8; 43] = [
    0x61, 0x29, 0xA1, 0x09, 0x06, 0x07, 0x60, 0x85, 0x74, 0x05, 0x08, 0x01, 0x01, 0xA2, 0x03, 0x02,
    0x01, 0x00, 0xA3, 0x05, 0xA1, 0x03, 0x02, 0x01, 0x00, 0xBE, 0x10, 0x04, 0x0E, 0x08, 0x00, 0x06,
    0x5F, 0x1F, 0x04, 0x00, 0x00, 0x18, 0x1D, 0x04, 0x00, 0x00, 0x07,
];

/// Decodes C-style escape sequences in a string field, falling back to raw text.
fn decode_str_field(s: &str) -> String {
    crate::parser::unescape_string(s).unwrap_or_else(|_| String::from(s))
}

/// Parses a 6-part dotted OBIS string (`A.B.C.D.E.F`) into 6 bytes, falling back to [`DEFAULT_OBIS_BYTES`].
pub(crate) fn parse_obis(raw: &str) -> [u8; 6] {
    let decoded = decode_str_field(raw);
    let mut octets = [0u8; 6];
    let mut count = 0usize;
    for part in decoded.trim().split('.') {
        if count >= 6 {
            return DEFAULT_OBIS_BYTES;
        }
        let Ok(v) = part.parse::<u8>() else {
            return DEFAULT_OBIS_BYTES;
        };
        octets[count] = v;
        count += 1;
    }
    if count == 6 {
        octets
    } else {
        DEFAULT_OBIS_BYTES
    }
}

/// Appends an A-XDR / BER length prefix for a COSEM `OctetString` value.
fn push_axdr_len(out: &mut Vec<u8>, len: usize) {
    if len <= 0x7F {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        let clamped = len.min(0xFF00);
        out.push(0x82);
        out.extend_from_slice(&(clamped as u16).to_be_bytes());
    }
}

/// Appends a COSEM `Data` choice: `double-long-unsigned(1)` when empty, or `OctetString` for `payload`.
fn push_cosem_data(out: &mut Vec<u8>, payload: &[u8]) {
    if payload.is_empty() {
        out.extend_from_slice(&[0x06, 0x00, 0x00, 0x00, 0x01]);
    } else {
        let max_len = payload.len().min(0xFF00);
        out.push(0x09);
        push_axdr_len(out, max_len);
        out.extend_from_slice(&payload[..max_len]);
    }
}

/// Builds a DLMS/COSEM WPDU + APDU byte payload from [`DlmsSpec`].
pub fn build_dlms_payload(ctx: &WireContext<'_>, spec: &DlmsSpec<'_>, payload: &[u8]) -> Vec<u8> {
    let _ = ctx;
    let client_wport = spec.client_wport.unwrap_or(DEFAULT_CLIENT_WPORT);
    let server_wport = spec.server_wport.unwrap_or(DEFAULT_SERVER_WPORT);
    let invoke_id = spec.invoke_id.unwrap_or(DEFAULT_INVOKE_ID);
    let obis = spec.obis.map_or(DEFAULT_OBIS_BYTES, parse_obis);
    let msg_type = spec.msg_type.unwrap_or("getrequest");

    let mut apdu = Vec::with_capacity(48 + payload.len().min(512));
    let (src_wport, dst_wport) = match msg_type {
        "aarq" => {
            apdu.extend_from_slice(&AARQ_APDU);
            (client_wport, server_wport)
        }
        "aare" => {
            apdu.extend_from_slice(&AARE_APDU);
            (server_wport, client_wport)
        }
        "getresponse" => {
            apdu.extend_from_slice(&[0xC4, 0x01, invoke_id, 0x00]);
            push_cosem_data(&mut apdu, payload);
            (server_wport, client_wport)
        }
        "setrequest" => {
            apdu.extend_from_slice(&[0xC1, 0x01, invoke_id, 0x00, 0x03]);
            apdu.extend_from_slice(&obis);
            apdu.extend_from_slice(&[0x02, 0x00]);
            push_cosem_data(&mut apdu, payload);
            (client_wport, server_wport)
        }
        "actionrequest" => {
            apdu.extend_from_slice(&[0xC3, 0x01, invoke_id, 0x00, 0x01]);
            apdu.extend_from_slice(&obis);
            apdu.extend_from_slice(&[0x01, 0x00]);
            (client_wport, server_wport)
        }
        _ => {
            apdu.extend_from_slice(&[0xC0, 0x01, invoke_id, 0x00, 0x03]);
            apdu.extend_from_slice(&obis);
            apdu.extend_from_slice(&[0x02, 0x00]);
            (client_wport, server_wport)
        }
    };

    let apdu_len = u16::try_from(apdu.len()).unwrap_or(u16::MAX);
    let mut out = Vec::with_capacity(8 + usize::from(apdu_len));
    out.extend_from_slice(&DLMS_WPDU_VERSION.to_be_bytes());
    out.extend_from_slice(&src_wport.to_be_bytes());
    out.extend_from_slice(&dst_wport.to_be_bytes());
    out.extend_from_slice(&apdu_len.to_be_bytes());
    out.extend_from_slice(&apdu[..usize::from(apdu_len)]);
    out
}
