//! Train Realtime Data Protocol (`trdp`) reverse decompiler.
//!
//! Standard: IEC 61375-2-3 (TCN TRDP).

use alloc::string::String;
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::builders::carriers::crc32_ieee;
use crate::builders::l7::trdp::{
    DEFAULT_COMID, DEFAULT_DATASET, DEFAULT_REPLY_TIMEOUT, DEFAULT_VERSION,
};
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_le_u32, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_ip_if, push_str_if, sd};

/// Decodes a 2-byte TRDP message type code into its lowercase `.frasm` name and MD flag.
fn decode_msgtype(code: [u8; 2]) -> Option<(&'static str, bool)> {
    match &code {
        b"Pd" => Some(("pd", false)),
        b"Pr" => Some(("pr", false)),
        b"Pp" => Some(("pp", false)),
        b"Pe" => Some(("pe", false)),
        b"Mn" => Some(("mn", true)),
        b"Mr" => Some(("mr", true)),
        b"Mp" => Some(("mp", true)),
        b"Mq" => Some(("mq", true)),
        b"Mc" => Some(("mc", true)),
        b"Me" => Some(("me", true)),
        _ => None,
    }
}

/// Extracts a NUL-terminated UTF-8 URI string from a fixed 32-byte field.
fn decode_uri(slice: &[u8]) -> Option<&str> {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    core::str::from_utf8(slice.get(..end)?).ok()
}

/// Attempts to dissect a `trdp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_trdp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 40 {
        return None;
    }
    let code: [u8; 2] = payload.get(6..8)?.try_into().ok()?;
    let (msgtype, is_md) = decode_msgtype(code)?;
    let hdr_len = if is_md { 116usize } else { 40usize };
    if payload.len() < hdr_len {
        return None;
    }

    let fcs_off = hdr_len.checked_sub(4)?;
    let wire_fcs = c_le_u32(payload, fcs_off)?;
    let calc_fcs = crc32_ieee(payload.get(..fcs_off)?);
    let badheaderfcs = if wire_fcs == calc_fcs {
        false
    } else if wire_fcs == (calc_fcs ^ 0xFFFF_FFFF) {
        true
    } else {
        return None;
    };

    let seqnum = c_be_u32(payload, 0)?;
    let version = c_be_u16(payload, 4)?;
    let comid = c_be_u32(payload, 8)?;
    let etbtopo = c_be_u32(payload, 12)?;
    let opertopo = c_be_u32(payload, 16)?;
    let dataset_len = usize::try_from(c_be_u32(payload, 20)?).ok()?;
    let data_end = hdr_len.checked_add(dataset_len)?;
    if data_end > payload.len() {
        return None;
    }
    let pad_len = (4 - (dataset_len % 4)) % 4;
    let total_end = data_end.checked_add(pad_len)?.min(payload.len());

    let mut tokens = String::from("trdp");
    push_if(&mut tokens, "seqnum", seqnum, 1);
    push_hex(
        &mut tokens,
        "version",
        u64::from(version),
        u64::from(DEFAULT_VERSION),
        4,
    );
    push_str_if(&mut tokens, "msgtype", msgtype, "pd");
    push_if(&mut tokens, "comid", comid, DEFAULT_COMID);
    push_if(&mut tokens, "etbtopo", etbtopo, 0);
    push_if(&mut tokens, "opertopo", opertopo, 0);

    if is_md {
        let replystatus = i32::from_be_bytes(payload.get(24..28)?.try_into().ok()?);
        let sessionid = payload.get(28..44)?;
        let replytimeout = c_be_u32(payload, 44)?;
        let srcuri = decode_uri(payload.get(48..80)?)?;
        let dsturi = decode_uri(payload.get(80..112)?)?;
        push_if(&mut tokens, "replystatus", replystatus, 0);
        push_bytes_if(&mut tokens, "sessionid", sessionid, &[0u8; 16]);
        push_if(
            &mut tokens,
            "replytimeout",
            replytimeout,
            DEFAULT_REPLY_TIMEOUT,
        );
        push_str_if(&mut tokens, "srcuri", srcuri, "");
        push_str_if(&mut tokens, "dsturi", dsturi, "");
    } else {
        let replycomid = c_be_u32(payload, 28)?;
        let ip_octets: [u8; 4] = payload.get(32..36)?.try_into().ok()?;
        let replyip = Ipv4Addr::from(ip_octets);
        push_if(&mut tokens, "replycomid", replycomid, 0);
        push_ip_if(&mut tokens, "replyip", replyip, Ipv4Addr::new(0, 0, 0, 0));
    }

    let dataset = payload.get(hdr_len..data_end)?;
    push_bytes_if(&mut tokens, "dataset", dataset, DEFAULT_DATASET);
    push_bool_if(&mut tokens, "badheaderfcs", badheaderfcs, false);

    let residual = payload.get(total_end..).unwrap_or(&[]).to_vec();
    Some(sd(Protocol::Trdp, tokens, residual))
}
