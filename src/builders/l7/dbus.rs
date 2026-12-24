//! D-Bus Wire Protocol (`dbus`) Layer 7 wire payload builder.
//!
//! Standard: freedesktop.org D-Bus Specification v0.41.

use alloc::vec::Vec;

use crate::ast::DbusSpec;
use crate::builders::WireContext;

/// Appends a `u32` respecting D-Bus endianness.
fn push_u32(out: &mut Vec<u8>, v: u32, le: bool) {
    if le {
        out.extend_from_slice(&v.to_le_bytes());
    } else {
        out.extend_from_slice(&v.to_be_bytes());
    }
}

/// Builds a `dbus` wire payload from `spec` and `payload_bytes`.
pub fn build_dbus_payload(
    _ctx: &WireContext<'_>,
    spec: &DbusSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let endian = spec.endian.unwrap_or("l");
    let le = endian != "B";
    let e_byte = if le { b'l' } else { b'B' };
    let msgtype = spec.msgtype.unwrap_or(1);
    let flags = spec.flags.unwrap_or(0);
    let version = spec.version.unwrap_or(1);
    let body = spec.body.as_deref().unwrap_or(&[]);
    let bodylen = spec
        .bodylen
        .unwrap_or_else(|| u32::try_from(body.len()).unwrap_or(u32::MAX));
    let serial = spec.serial.unwrap_or(1);
    let fieldslen = spec.fieldslen.unwrap_or(0);

    let mut out = Vec::with_capacity(16 + body.len() + payload_bytes.len());
    out.extend_from_slice(&[e_byte, msgtype, flags, version]);
    push_u32(&mut out, bodylen, le);
    push_u32(&mut out, serial, le);
    push_u32(&mut out, fieldslen, le);
    out.extend_from_slice(body);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
