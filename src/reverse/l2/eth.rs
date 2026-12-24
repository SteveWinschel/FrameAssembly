//! Raw Ethernet II Frame Fallback (`eth`) reverse decompiler.
//!
//! Standard: IEEE 802.3 Ethernet II (default EtherType 0x88B5 IEEE Local Experimental).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Dissects an unrecognized untagged Ethernet II frame into canonical `eth` `.frasm` tokens.
pub(crate) fn dissect_eth(ethertype: u16, payload: &[u8]) -> ProtocolDissection {
    let mut tokens = String::from("eth");
    if ethertype != 0x88B5 {
        let _ = write!(tokens, " ethertype 0x{ethertype:04x}");
    }
    let residual = if payload == crate::builders::l2::eth::DEFAULT_BODY {
        alloc::vec::Vec::new()
    } else {
        payload.to_vec()
    };
    ProtocolDissection {
        protocol: Protocol::Eth,
        tokens,
        residual_payload: residual,
        explicit_transport: None,
    }
}
