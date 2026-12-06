//! BitTorrent Peer Wire Protocol (BEP 3) Layer 7 wire builder.
//!
//! Serializes BEP 3 BitTorrent swarm handshakes (68 bytes: `\x13BitTorrent protocol`, 8 reserved
//! zero bytes, 20-byte `info_hash`, and 20-byte `peer_id`) and 4-byte big-endian length-prefixed
//! peer-wire control and data frames (`keepalive`, `choke`, `unchoke`, `interested`, `have`,
//! `request`, and `piece`). For `piece` PDUs, user `payload` / `hexpayload` bytes populate the
//! block body (defaulting to `b"DATA"` when omitted).

use alloc::vec::Vec;

use crate::ast::BittorrentSpec;
use crate::builders::WireContext;

/// 20-byte BEP 3 protocol identifier (`0x13 || "BitTorrent protocol"`).
const BT_PSTR: &[u8; 20] = b"\x13BitTorrent protocol";

/// Decodes a hex string into a fixed 20-byte array, zero-padding short inputs or filling with `default_byte`.
fn decode_bt_id20(raw: Option<&str>, default_byte: u8) -> [u8; 20] {
    let mut out = [default_byte; 20];
    let Some(s) = raw else {
        return out;
    };
    let clean = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    let nibbles: Vec<u8> = clean
        .bytes()
        .filter_map(|b| match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        })
        .collect();
    if nibbles.is_empty() {
        return out;
    }
    out = [0u8; 20];
    let mut decoded = Vec::with_capacity(nibbles.len().div_ceil(2));
    let mut idx = 0;
    if nibbles.len() % 2 == 1 {
        decoded.push(nibbles[0]);
        idx = 1;
    }
    while idx + 1 < nibbles.len() {
        decoded.push((nibbles[idx] << 4) | nibbles[idx + 1]);
        idx += 2;
    }
    let copy_len = decoded.len().min(20);
    out[..copy_len].copy_from_slice(&decoded[..copy_len]);
    out
}

/// Builds a BEP 3 BitTorrent Peer Wire (`bittorrent`) payload from [`WireContext`] and [`BittorrentSpec`].
pub fn build_bittorrent_payload(
    _ctx: &WireContext,
    spec: &BittorrentSpec<'_>,
    payload: &[u8],
) -> Vec<u8> {
    let piece_index = spec.piece_index.unwrap_or(0);
    match spec.msg_type {
        Some("keepalive") => alloc::vec![0, 0, 0, 0],
        Some("choke") => alloc::vec![0, 0, 0, 1, 0],
        Some("unchoke") => alloc::vec![0, 0, 0, 1, 1],
        Some("interested") => alloc::vec![0, 0, 0, 1, 2],
        Some("have") => {
            let mut out = Vec::with_capacity(9);
            out.extend_from_slice(&5u32.to_be_bytes());
            out.push(4);
            out.extend_from_slice(&piece_index.to_be_bytes());
            out
        }
        Some("request") => {
            let mut out = Vec::with_capacity(17);
            out.extend_from_slice(&13u32.to_be_bytes());
            out.push(6);
            out.extend_from_slice(&piece_index.to_be_bytes());
            out.extend_from_slice(&0u32.to_be_bytes()); // begin offset
            out.extend_from_slice(&16384u32.to_be_bytes()); // block length
            out
        }
        Some("piece") => {
            let block = if payload.is_empty() {
                b"DATA".as_slice()
            } else {
                payload
            };
            let msg_len = (9 + block.len()) as u32;
            let mut out = Vec::with_capacity(4 + 9 + block.len());
            out.extend_from_slice(&msg_len.to_be_bytes());
            out.push(7);
            out.extend_from_slice(&piece_index.to_be_bytes());
            out.extend_from_slice(&0u32.to_be_bytes()); // begin offset
            out.extend_from_slice(block);
            out
        }
        _ => {
            // Default 68-byte BEP 3 handshake
            let mut out = Vec::with_capacity(68);
            out.extend_from_slice(BT_PSTR);
            out.extend_from_slice(&[0u8; 8]);
            out.extend_from_slice(&decode_bt_id20(spec.info_hash, 0x11));
            out.extend_from_slice(&decode_bt_id20(spec.peer_id, 0x22));
            out
        }
    }
}
