//! Internet Key Exchange v2 (IKEv2, RFC 7296) Layer 3 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for RFC 7296 Internet Key
//! Exchange v2 (`ikev2`) control messages carried over UDP ports `500` and `4500`. It validates
//! the 28-byte IKEv2 header and version byte (`0x20`), extracts exchange subtype (`sainit`,
//! `auth`, `createchildsa`, `informational`), 64-bit `initiatorspi` and `responderspi`,
//! `nextpayload`, `flags`, and `msgid`, and elides default `SAi1+KEi+Ni` / `SAr1+KEr+Nr` / `SK`
//! payloads into canonical `.frasm` tokens.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::{IkeExchange, Protocol};
use crate::reverse::{ProtocolDissection, be_u32, be_u64, push_hex, push_if, sd};

/// Decompiles an RFC 7296 `ikev2` UDP payload (ports `500` and `4500`) into a [`ProtocolDissection`].
pub(crate) fn dissect_ikev2(bytes: &[u8]) -> Option<ProtocolDissection> {
    if bytes.len() < 28 || bytes[17] != 0x20 {
        return None;
    }
    let initiator_spi = be_u64(bytes, 0);
    let responder_spi = be_u64(bytes, 8);
    let next_payload = bytes[16];
    let exchange_type = bytes[18];
    let flags = bytes[19];
    let msg_id = be_u32(bytes, 20);
    let (kw, exchange) = match exchange_type {
        35 => (" auth", IkeExchange::Auth),
        36 => (" createchildsa", IkeExchange::CreateChildSa),
        37 => (" informational", IkeExchange::Informational),
        _ => (" sainit", IkeExchange::SaInit),
    };
    let mut tokens = String::from("ikev2");
    tokens.push_str(kw);
    push_hex(
        &mut tokens,
        "initiatorspi",
        initiator_spi,
        0x0102_0304_0506_0708,
        16,
    );
    push_hex(&mut tokens, "responderspi", responder_spi, 0, 16);
    let (def_next_payload, def_body) =
        crate::builders::l3::ikev2::default_ikev2_payload(exchange, (flags & 0x20) != 0);
    let body = &bytes[28..];
    let is_default_body = next_payload == def_next_payload && body == def_body.as_slice();
    if !is_default_body {
        push_if(&mut tokens, "nextpayload", next_payload, 0);
    }
    push_hex(&mut tokens, "flags", u64::from(flags), 0x08, 2);
    push_if(&mut tokens, "msgid", msg_id, 0);
    let residual = if is_default_body {
        Vec::new()
    } else {
        body.to_vec()
    };
    Some(sd(Protocol::Ikev2, tokens, residual))
}
