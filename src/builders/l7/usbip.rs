//! Linux USB/IP Protocol (`usbip`) Layer 7 wire payload builder.
//!
//! Standard: Linux kernel Documentation/usb/usbip_protocol.rst (TCP 3240).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::UsbipSpec;
use crate::builders::WireContext;

/// Default zero-modifier `usbip` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x01, 0x11, 0x80, 0x05, 0x00, 0x00, 0x00, 0x00];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Builds a `usbip` wire payload from `spec` and `payload_bytes`.
pub fn build_usbip_payload(
    _ctx: &WireContext<'_>,
    spec: &UsbipSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == UsbipSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let default_op = if spec.busid.is_some() { 0x8003 } else { 0x8005 };
    let data = spec.data.as_deref().unwrap_or(&[]);
    let mut out = Vec::with_capacity(
        8 + if spec.busid.is_some() { 32 } else { 0 } + data.len() + payload_bytes.len(),
    );
    out.extend_from_slice(&spec.version.unwrap_or(0x0111).to_be_bytes());
    out.extend_from_slice(&spec.operation.unwrap_or(default_op).to_be_bytes());
    out.extend_from_slice(&spec.status.unwrap_or(0).to_be_bytes());
    if let Some(busid) = spec.busid.map(dec) {
        let mut slot = [0u8; 32];
        let bb = busid.as_bytes();
        let bn = bb.len().min(32);
        slot[..bn].copy_from_slice(&bb[..bn]);
        out.extend_from_slice(&slot);
    }
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}
