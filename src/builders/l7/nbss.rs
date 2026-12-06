//! NetBIOS Session Service (NBSS, RFC 1001 / RFC 1002) Layer 7 wire builder.
//!
//! Synthesizes RFC 1001 / RFC 1002 NetBIOS Session Service (`nbss`) frames carried over TCP
//! port `139`. Produces the 4-byte NBSS header (`type`, `flags` carrying length bit 16, 16-bit
//! length) and opcode-specific payloads for Session Request (`0x81` with 34-byte RFC 1001
//! First-Level Encoded `calledname` and `callingname` labels), Positive/Negative/Retarget
//! responses (`0x82..=0x84`), Keep-Alive (`0x85`), and Session Message (`0x00`).
//!
//! Canonical `.frasm` syntax:
//! `a -> b nbss [sessionreq | posresp | negresp | retarget | keepalive | message] [calledname "<str>"] [callingname "<str>"]`

use alloc::vec::Vec;

use crate::ast::NbssSpec;
use crate::builders::WireContext;

/// Encodes a NetBIOS name into a 34-byte RFC 1001 First-Level Encoded wire label (`0x20 <32 nibble chars> 0x00`).
pub(crate) fn encode_netbios_first_level(name: &str, suffix: u8) -> [u8; 34] {
    let mut padded = [b' '; 16];
    let bytes = name.as_bytes();
    let copy_len = bytes.len().min(15);
    for (idx, &b) in bytes[..copy_len].iter().enumerate() {
        padded[idx] = b.to_ascii_uppercase();
    }
    padded[15] = suffix;

    let mut out = [0u8; 34];
    out[0] = 0x20;
    for (idx, &b) in padded.iter().enumerate() {
        out[1 + idx * 2] = b'A' + (b >> 4);
        out[2 + idx * 2] = b'A' + (b & 0x0F);
    }
    out[33] = 0x00;
    out
}

/// Pushes the 4-byte RFC 1002 NBSS header (`Type`, 17-bit length across `Flags` bit 0 and `Length`).
fn push_nbss_hdr(out: &mut Vec<u8>, msg_type: u8, len: usize) {
    let clamped = len.min(0x01_FFFF);
    out.push(msg_type);
    out.push(((clamped >> 16) as u8) & 0x01);
    out.extend_from_slice(&((clamped & 0xFFFF) as u16).to_be_bytes());
}

/// Builds an RFC 1001 / RFC 1002 NetBIOS Session Service (`nbss`) Layer 7 payload.
pub fn build_nbss_payload(
    _ctx: &WireContext,
    spec: &NbssSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mode = spec.msg_type.unwrap_or("sessionreq");
    let called = spec.called_name.unwrap_or("SERVER");
    let calling = spec.calling_name.unwrap_or("CLIENT");

    let mut out = Vec::with_capacity(80 + payload_bytes.len());
    match mode {
        "posresp" => {
            push_nbss_hdr(&mut out, 0x82, 0);
            if !payload_bytes.is_empty() {
                out.extend_from_slice(payload_bytes);
            }
        }
        "negresp" => {
            push_nbss_hdr(&mut out, 0x83, 1);
            out.push(0x82); // Called name not present
            if !payload_bytes.is_empty() {
                out.extend_from_slice(payload_bytes);
            }
        }
        "retarget" => {
            push_nbss_hdr(&mut out, 0x84, 6);
            out.extend_from_slice(&[10, 0, 0, 3]);
            out.extend_from_slice(&139_u16.to_be_bytes());
            if !payload_bytes.is_empty() {
                out.extend_from_slice(payload_bytes);
            }
        }
        "keepalive" => {
            push_nbss_hdr(&mut out, 0x85, 0);
            if !payload_bytes.is_empty() {
                out.extend_from_slice(payload_bytes);
            }
        }
        "message" => {
            push_nbss_hdr(&mut out, 0x00, payload_bytes.len());
            if !payload_bytes.is_empty() {
                out.extend_from_slice(payload_bytes);
            }
        }
        _ => {
            push_nbss_hdr(&mut out, 0x81, 68);
            out.extend_from_slice(&encode_netbios_first_level(called, 0x20));
            out.extend_from_slice(&encode_netbios_first_level(calling, 0x20));
            if !payload_bytes.is_empty() {
                out.extend_from_slice(payload_bytes);
            }
        }
    }
    out
}
