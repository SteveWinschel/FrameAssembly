//! WireGuard Noise_IK Cryptographic VPN Tunnel Layer 3 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for `wireguard` VPN packets
//! carried over UDP port `51820`. It validates the 4-byte message type (`1..=4`) and zeroed
//! reserved bytes, and decodes handshake `initiation` (`sender`), handshake `response` (`sender`,
//! `receiver`), `cookie` reply (`receiver`), and transport `data` (`receiver`, `counter`) messages
//! into canonical `.frasm` statements.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, le_u32, push_if, sd};

/// Decompiles a `wireguard` UDP payload (port `51820`) into a [`ProtocolDissection`].
pub(crate) fn dissect_wireguard(bytes: &[u8]) -> Option<ProtocolDissection> {
    if bytes.len() < 16 || !matches!(bytes[0], 1..=4) || bytes[1..4] != [0, 0, 0] {
        return None;
    }
    let mut tokens = String::from("wireguard");
    let residual = match bytes[0] {
        1 if bytes.len() >= 148 => {
            tokens.push_str(" initiation");
            push_if(&mut tokens, "sender", le_u32(bytes, 4), 1);
            bytes[148..].to_vec()
        }
        2 if bytes.len() >= 92 => {
            tokens.push_str(" response");
            push_if(&mut tokens, "sender", le_u32(bytes, 4), 1);
            push_if(&mut tokens, "receiver", le_u32(bytes, 8), 2);
            bytes[92..].to_vec()
        }
        3 if bytes.len() >= 64 => {
            tokens.push_str(" cookie");
            push_if(&mut tokens, "receiver", le_u32(bytes, 4), 1);
            bytes[64..].to_vec()
        }
        4 => {
            tokens.push_str(" data");
            let mut counter = [0u8; 8];
            counter.copy_from_slice(&bytes[8..16]);
            push_if(&mut tokens, "receiver", le_u32(bytes, 4), 1);
            push_if(&mut tokens, "counter", u64::from_le_bytes(counter), 0);
            if bytes[16..] == [0u8; 16] {
                Vec::new()
            } else {
                bytes[16..].to_vec()
            }
        }
        _ => return None,
    };
    Some(sd(Protocol::Wireguard, tokens, residual))
}
