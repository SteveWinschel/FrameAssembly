//! Raw IPv4/IPv6 Experimental Payload Fallback (`rawip`) reverse decompiler.
//!
//! Standard: RFC 3692 (IP protocol 253 Experimental/Testing).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if};

/// Dissects an unrecognized IPv4/IPv6 protocol number into canonical `rawip` `.frasm` tokens.
pub(crate) fn dissect_rawip(ip_proto: u8, payload: &[u8]) -> ProtocolDissection {
    let mut tokens = String::from("rawip");
    push_if(&mut tokens, "proto", ip_proto, 253);
    let residual = if payload == crate::builders::l3::rawip::DEFAULT_BODY {
        alloc::vec::Vec::new()
    } else {
        payload.to_vec()
    };
    ProtocolDissection {
        protocol: Protocol::Rawip,
        tokens,
        residual_payload: residual,
        explicit_transport: None,
    }
}
