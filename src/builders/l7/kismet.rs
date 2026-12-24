//! Kismet Wireless IDS (`kismet`) wire payload builder.
//!
//! Standard: Kismet Classic Text Protocol.

use crate::ast::KismetSpec;
use crate::builders::WireContext;
use alloc::format;
use alloc::vec::Vec;

/// Builds a `kismet` wire payload from `spec` and `payload_bytes`.
pub fn build_kismet_payload(
    _ctx: &WireContext<'_>,
    spec: &KismetSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let line = if spec.clientcmd {
        format!(
            "!{} {}\n",
            spec.cmdid.unwrap_or(0),
            spec.text.unwrap_or("CAPABILITY")
        )
    } else if spec.time {
        format!("*TIME: {}\n", spec.epoch.unwrap_or(1_700_000_000))
    } else if spec.proto {
        format!("*PROTOCOLS: {}\n", spec.text.unwrap_or("0.0"))
    } else if spec.status {
        format!("*STATUS: {}\n", spec.text.unwrap_or("0.0"))
    } else if let Some(tag) = spec.tag {
        format!("*{tag}: {}\n", spec.text.or(spec.version).unwrap_or("0.0"))
    } else {
        let _ = spec.banner;
        format!("*KISMET: {}\n", spec.version.or(spec.text).unwrap_or("0.0"))
    };
    let mut out = Vec::with_capacity(line.len() + payload_bytes.len());
    out.extend_from_slice(line.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
