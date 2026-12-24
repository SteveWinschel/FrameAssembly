//! Android Debug Bridge Client-Server (`adbcs`) Layer 7 wire payload builder.
//!
//! Standard: Android ADB Host Server ASCII Protocol (TCP 5037).

use alloc::format;
use alloc::vec::Vec;

use crate::ast::AdbcsSpec;
use crate::builders::WireContext;

/// Builds an `adbcs` wire payload from `spec` and `payload_bytes`.
pub fn build_adbcs_payload(
    _ctx: &WireContext<'_>,
    spec: &AdbcsSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + payload_bytes.len());
    match spec.status {
        Some("OKAY") => out.extend_from_slice(b"OKAY"),
        Some("FAIL") => {
            let reason = spec.failreason.unwrap_or("");
            let hl = format!("{:04x}", reason.len());
            out.extend_from_slice(b"FAIL");
            out.extend_from_slice(hl.as_bytes());
            out.extend_from_slice(reason.as_bytes());
        }
        _ => {
            let svc = spec.service.unwrap_or("host:version");
            let hl = match spec.hexlen {
                Some(h) if h.len() == 4 => alloc::string::String::from(h),
                _ => format!("{:04x}", svc.len()),
            };
            out.extend_from_slice(hl.as_bytes());
            out.extend_from_slice(svc.as_bytes());
        }
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
