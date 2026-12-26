//! Linux USB/IP Protocol (`usbip`) reverse decompiler.
//!
//! Standard: Linux kernel Documentation/usb/usbip_protocol.rst (TCP 3240).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_str_if};

/// Attempts to dissect a `usbip` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_usbip(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let version = c_be_u16(payload, 0)?;
    let operation = c_be_u16(payload, 2)?;
    let status = c_be_u32(payload, 4)?;
    let tail = payload.get(8..)?;

    let mut tokens = String::from("usbip");
    push_hex(&mut tokens, "version", u64::from(version), 0x0111, 4);
    push_hex(&mut tokens, "operation", u64::from(operation), 0x8005, 4);
    push_if(&mut tokens, "status", status, 0);

    let data = if tail.len() >= 32
        && operation == 0x8003
        && let Some(slot) = tail.get(..32)
        && let Some(nul) = slot.iter().position(|&b| b == 0)
        && slot.get(nul..)?.iter().all(|&b| b == 0)
        && let Ok(busid) = core::str::from_utf8(slot.get(..nul)?)
        && busid.bytes().all(|b| b.is_ascii_graphic())
    {
        push_str_if(&mut tokens, "busid", busid, "");
        tail.get(32..)?
    } else {
        tail
    };
    push_bytes_if(&mut tokens, "data", data, &[]);

    Some(ProtocolDissection {
        protocol: Protocol::Usbip,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
