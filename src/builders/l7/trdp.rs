//! Train Realtime Data Protocol (`trdp`) wire payload builder.
//!
//! Standard: IEC 61375-2-3 (TCN TRDP).

use alloc::vec::Vec;
use core::net::IpAddr;

use crate::ast::TrdpSpec;
use crate::builders::WireContext;
use crate::builders::carriers::crc32_ieee;

/// Default TRDP protocol version (`1.0`).
pub(crate) const DEFAULT_VERSION: u16 = 0x0100;
/// Default TRDP communication identifier.
pub(crate) const DEFAULT_COMID: u32 = 1001;
/// Default TRDP MD reply timeout in microseconds.
pub(crate) const DEFAULT_REPLY_TIMEOUT: u32 = 100_000;
/// Default TRDP dataset bytes.
pub(crate) const DEFAULT_DATASET: &[u8] = &[0x00, 0x00, 0x00, 0x00];

/// Maps a `.frasm` TRDP message type name to its 2-byte wire code and MD flag.
fn encode_msgtype(name: &str) -> ([u8; 2], bool) {
    match name {
        "pd" | "Pd" => (*b"Pd", false),
        "pr" | "Pr" => (*b"Pr", false),
        "pp" | "Pp" => (*b"Pp", false),
        "pe" | "Pe" => (*b"Pe", false),
        "mn" | "Mn" => (*b"Mn", true),
        "mr" | "Mr" => (*b"Mr", true),
        "mp" | "Mp" => (*b"Mp", true),
        "mq" | "Mq" => (*b"Mq", true),
        "mc" | "Mc" => (*b"Mc", true),
        "me" | "Me" => (*b"Me", true),
        _ => (*b"Pd", false),
    }
}

/// Copies up to 32 UTF-8 bytes of `text` into a NUL-padded fixed array.
fn encode_uri_32(text: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    let bytes = text.as_bytes();
    let n = bytes.len().min(32);
    out[..n].copy_from_slice(&bytes[..n]);
    out
}

/// Builds a `trdp` wire payload from `spec` and `payload_bytes`.
pub fn build_trdp_payload(
    _ctx: &WireContext<'_>,
    spec: &TrdpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let seqnum = spec.seqnum.unwrap_or(1);
    let version = spec.version.unwrap_or(DEFAULT_VERSION);
    let (msg_code, is_md) = encode_msgtype(spec.msgtype.unwrap_or("pd"));
    let comid = spec.comid.unwrap_or(DEFAULT_COMID);
    let etbtopo = spec.etbtopo.unwrap_or(0);
    let opertopo = spec.opertopo.unwrap_or(0);
    let replycomid = spec.replycomid.unwrap_or(0);
    let replyip = match spec.replyip {
        Some(IpAddr::V4(v4)) => v4.octets(),
        _ => [0, 0, 0, 0],
    };
    let replystatus = spec.replystatus.unwrap_or(0);
    let mut sessionid = [0u8; 16];
    if let Some(src) = &spec.sessionid {
        let n = src.len().min(16);
        sessionid[..n].copy_from_slice(&src[..n]);
    }
    let replytimeout = spec.replytimeout.unwrap_or(DEFAULT_REPLY_TIMEOUT);
    let srcuri = encode_uri_32(spec.srcuri.unwrap_or(""));
    let dsturi = encode_uri_32(spec.dsturi.unwrap_or(""));
    let dataset = spec.dataset.as_deref().unwrap_or(DEFAULT_DATASET);
    let badfcs = spec.badheaderfcs.unwrap_or(false);

    let hdr_len = if is_md { 116 } else { 40 };
    let pad_len = (4 - (dataset.len() % 4)) % 4;
    let mut body = Vec::with_capacity(hdr_len + dataset.len() + pad_len + payload_bytes.len());
    body.extend_from_slice(&seqnum.to_be_bytes());
    body.extend_from_slice(&version.to_be_bytes());
    body.extend_from_slice(&msg_code);
    body.extend_from_slice(&comid.to_be_bytes());
    body.extend_from_slice(&etbtopo.to_be_bytes());
    body.extend_from_slice(&opertopo.to_be_bytes());
    body.extend_from_slice(&(dataset.len() as u32).to_be_bytes());

    if is_md {
        body.extend_from_slice(&replystatus.to_be_bytes());
        body.extend_from_slice(&sessionid);
        body.extend_from_slice(&replytimeout.to_be_bytes());
        body.extend_from_slice(&srcuri);
        body.extend_from_slice(&dsturi);
    } else {
        body.extend_from_slice(&0u32.to_be_bytes());
        body.extend_from_slice(&replycomid.to_be_bytes());
        body.extend_from_slice(&replyip);
    }

    let mut fcs = crc32_ieee(&body);
    if badfcs {
        fcs ^= 0xFFFF_FFFF;
    }
    body.extend_from_slice(&fcs.to_le_bytes());
    body.extend_from_slice(dataset);
    body.resize(body.len() + pad_len, 0u8);

    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
