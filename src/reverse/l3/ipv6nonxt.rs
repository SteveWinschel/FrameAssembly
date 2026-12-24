//! IPv6 No Next Header (`ipv6nonxt`) reverse decompiler.
//!
//! Standard: RFC 8200 §4.7.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::push_bytes_if;

/// Attempts to dissect an `ipv6nonxt` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ipv6nonxt(payload: &[u8]) -> Option<ProtocolDissection> {
    let mut tokens = String::from("ipv6nonxt");
    push_bytes_if(&mut tokens, "data", payload, &[]);
    Some(ProtocolDissection {
        protocol: Protocol::Ipv6nonxt,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
