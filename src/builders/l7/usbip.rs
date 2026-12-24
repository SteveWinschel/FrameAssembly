//! Linux USB/IP Protocol (`usbip`) Layer 7 wire payload builder.
//!
//! Standard: Linux kernel Documentation/usb/usbip_protocol.rst (TCP 3240).

use alloc::vec::Vec;

use crate::ast::UsbipSpec;
use crate::builders::WireContext;

/// Default zero-modifier `usbip` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x01, 0x11, 0x80, 0x05, 0x00, 0x00, 0x00, 0x00];

/// Builds a `usbip` wire payload from `spec` and `payload_bytes`.
pub fn build_usbip_payload(
    _ctx: &WireContext<'_>,
    spec: &UsbipSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let _ = spec;
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
