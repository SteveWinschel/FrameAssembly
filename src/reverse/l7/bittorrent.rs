//! BitTorrent Peer Wire Protocol (BEP 3) Layer 7 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for BEP 3 BitTorrent Peer
//! Wire Protocol frames (`bittorrent`) over TCP port `6881` (or `transport sctp`). Standard
//! 68-byte handshakes beginning with `\x13BitTorrent protocol` match both on port `6881` and
//! during custom-port signature fallback, whereas 4-byte length-prefixed control and data PDUs
//! (`keepalive`, `choke`, `unchoke`, `interested`, `have`, `request`, and `piece`) require port
//! `6881` to avoid false positives on arbitrary binary streams.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::{Protocol, TransportProto};
use crate::reverse::{ProtocolDissection, be_u32, bytes_to_hex_lower, sd_tp};

/// 20-byte BEP 3 protocol identifier (`0x13 || "BitTorrent protocol"`).
const BT_PSTR: &[u8; 20] = b"\x13BitTorrent protocol";

/// Decompiles a BEP 3 BitTorrent Peer Wire (`bittorrent`) packet into a [`ProtocolDissection`].
pub(crate) fn dissect_bittorrent(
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

    if payload.len() == 68
        && payload.starts_with(BT_PSTR)
        && payload.get(20..28) == Some(&[0u8; 8])
    {
        let info_hash = payload.get(28..48)?;
        let peer_id = payload.get(48..68)?;
        let mut tokens = String::from("bittorrent");
        if info_hash != [0x11u8; 20] {
            let _ = write!(tokens, " infohash \"{}\"", bytes_to_hex_lower(info_hash));
        }
        if peer_id != [0x22u8; 20] {
            let _ = write!(tokens, " peerid \"{}\"", bytes_to_hex_lower(peer_id));
        }
        return Some(sd_tp(
            Protocol::Bittorrent,
            tokens,
            Vec::new(),
            explicit_transport,
        ));
    }

    if src_port != 6881 && dst_port != 6881 {
        return None;
    }

    if payload == [0u8, 0, 0, 0] {
        return Some(sd_tp(
            Protocol::Bittorrent,
            String::from("bittorrent keepalive"),
            Vec::new(),
            explicit_transport,
        ));
    }

    if payload.len() < 5 {
        return None;
    }

    let msg_len = be_u32(payload, 0) as usize;
    if payload.len().checked_sub(4) != Some(msg_len) {
        return None;
    }
    let msg_id = *payload.get(4)?;

    let mut tokens = String::from("bittorrent");
    let mut residual = Vec::new();
    match (msg_len, msg_id) {
        (1, 0) => tokens.push_str(" choke"),
        (1, 1) => tokens.push_str(" unchoke"),
        (1, 2) => tokens.push_str(" interested"),
        (5, 4) => {
            let piece_idx = be_u32(payload, 5);
            tokens.push_str(" have");
            if piece_idx != 0 {
                let _ = write!(tokens, " pieceindex {piece_idx}");
            }
        }
        (13, 6) => {
            let piece_idx = be_u32(payload, 5);
            let begin = be_u32(payload, 9);
            let block_len = be_u32(payload, 13);
            if begin != 0 || block_len != 16_384 {
                return None;
            }
            tokens.push_str(" request");
            if piece_idx != 0 {
                let _ = write!(tokens, " pieceindex {piece_idx}");
            }
        }
        (n, 7) if n >= 9 => {
            let piece_idx = be_u32(payload, 5);
            let begin = be_u32(payload, 9);
            if begin != 0 {
                return None;
            }
            let block = payload.get(13..)?;
            tokens.push_str(" piece");
            if piece_idx != 0 {
                let _ = write!(tokens, " pieceindex {piece_idx}");
            }
            if block != b"DATA" {
                residual.extend_from_slice(block);
            }
        }
        _ => return None,
    }

    Some(sd_tp(
        Protocol::Bittorrent,
        tokens,
        residual,
        explicit_transport,
    ))
}
