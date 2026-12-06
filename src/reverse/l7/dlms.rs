//! DLMS/COSEM (`dlms`, IEC 62056) Layer 7 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe reverse dissector for DLMS/COSEM WPDU packets over TCP
//! or UDP port `4059` and universal L4 transport carriers. It validates the 8-byte WPDU header,
//! identifies `aarq`, `aare`, `getrequest`, `getresponse`, `setrequest`, and `actionrequest` APDUs,
//! restores `clientwport`/`serverwport`, `invokeid`, dotted `obis` identifiers, and residual `Data`
//! octet payloads while eliding defaults for 1:1 roundtrip reconstruction.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::{Protocol, TransportProto};
use crate::builders::l7::dlms::{
    DEFAULT_CLIENT_WPORT, DEFAULT_INVOKE_ID, DEFAULT_OBIS_BYTES, DEFAULT_SERVER_WPORT,
    DLMS_WPDU_VERSION,
};
use crate::reverse::{ProtocolDissection, sd_tp};

/// Default `double-long-unsigned(1)` COSEM data payload generated when no user payload is supplied.
const DEFAULT_COSEM_U32: [u8; 5] = [0x06, 0x00, 0x00, 0x00, 0x01];

/// Formats a 6-byte OBIS identifier into dotted decimal notation (`a.b.c.d.e.f`).
fn format_obis(bytes: &[u8]) -> Option<String> {
    if bytes.len() != 6 {
        return None;
    }
    Some(alloc::format!(
        "{}.{}.{}.{}.{}.{}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5]
    ))
}

/// Extracts residual bytes from a trailing COSEM `Data` section encoded by [`crate::builders::l7::dlms`].
fn parse_cosem_data(data: &[u8]) -> Option<Vec<u8>> {
    if data == DEFAULT_COSEM_U32 {
        return Some(Vec::new());
    }
    if *data.first()? != 0x09 {
        return Some(Vec::new());
    }
    let len_byte = *data.get(1)?;
    let (val_len, hdr_len) = if len_byte <= 0x7F {
        (usize::from(len_byte), 2usize)
    } else if len_byte == 0x81 {
        (usize::from(*data.get(2)?), 3usize)
    } else if len_byte == 0x82 {
        let len = super::checked_be_u16(data, 2)? as usize;
        (len, 4usize)
    } else {
        return None;
    };
    let end = hdr_len.checked_add(val_len)?;
    data.get(hdr_len..end).map(|s| s.to_vec())
}

/// Dissects a DLMS/COSEM WPDU packet into canonical `.frasm` tokens.
pub(crate) fn dissect_dlms(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    let explicit_transport = if transport.is_universal_carrier() {
        Some(transport)
    } else if transport == TransportProto::Tcp {
        None
    } else if transport == TransportProto::Udp {
        Some(TransportProto::Udp)
    } else {
        return None;
    };

    if src_port != 4059 && dst_port != 4059 && !transport.is_universal_carrier() {
        return None;
    }

    if payload.len() < 10 {
        return None;
    }
    let version = super::checked_be_u16(payload, 0)?;
    if version != DLMS_WPDU_VERSION {
        return None;
    }
    let src_wport = super::checked_be_u16(payload, 2)?;
    let dst_wport = super::checked_be_u16(payload, 4)?;
    let wpdu_len = usize::from(super::checked_be_u16(payload, 6)?);
    let end = 8usize.checked_add(wpdu_len)?;
    let apdu = payload.get(8..end)?;
    if apdu.len() < 2 {
        return None;
    }

    let mut tokens = String::from("dlms");
    let mut residual = Vec::new();
    let mut is_response = false;
    let mut invoke_id_opt: Option<u8> = None;
    let mut obis_slice: Option<&[u8]> = None;

    match apdu[0] {
        0x60 => {
            if apdu.len() < 4 || usize::from(apdu[1]).checked_add(2)? != apdu.len() {
                return None;
            }
            tokens.push_str(" aarq");
        }
        0x61 => {
            if apdu.len() < 4 || usize::from(apdu[1]).checked_add(2)? != apdu.len() {
                return None;
            }
            tokens.push_str(" aare");
            is_response = true;
        }
        0xC0 => {
            if apdu.len() < 13 || apdu[1] != 0x01 {
                return None;
            }
            invoke_id_opt = Some(apdu[2]);
            obis_slice = apdu.get(5..11);
        }
        0xC4 => {
            if apdu.len() < 6 || apdu[1] != 0x01 {
                return None;
            }
            tokens.push_str(" getresponse");
            is_response = true;
            invoke_id_opt = Some(apdu[2]);
            residual = parse_cosem_data(apdu.get(4..)?).unwrap_or_default();
        }
        0xC1 => {
            if apdu.len() < 15 || apdu[1] != 0x01 {
                return None;
            }
            tokens.push_str(" setrequest");
            invoke_id_opt = Some(apdu[2]);
            obis_slice = apdu.get(5..11);
            residual = parse_cosem_data(apdu.get(13..)?).unwrap_or_default();
        }
        0xC3 => {
            if apdu.len() < 13 || apdu[1] != 0x01 {
                return None;
            }
            tokens.push_str(" actionrequest");
            invoke_id_opt = Some(apdu[2]);
            obis_slice = apdu.get(5..11);
        }
        _ => return None,
    }

    let (client_wport, server_wport) = if is_response {
        (dst_wport, src_wport)
    } else {
        (src_wport, dst_wport)
    };
    if client_wport != DEFAULT_CLIENT_WPORT {
        let _ = write!(tokens, " clientwport {}", client_wport);
    }
    if server_wport != DEFAULT_SERVER_WPORT {
        let _ = write!(tokens, " serverwport {}", server_wport);
    }
    if let Some(invoke_id) = invoke_id_opt
        && invoke_id != DEFAULT_INVOKE_ID
    {
        let _ = write!(tokens, " invokeid {}", invoke_id);
    }
    if let Some(obis) = obis_slice
        && obis != DEFAULT_OBIS_BYTES
        && let Some(obis_str) = format_obis(obis)
    {
        super::push_str_mod(&mut tokens, "obis", &obis_str);
    }

    Some(sd_tp(Protocol::Dlms, tokens, residual, explicit_transport))
}
