//! Sippy RTPproxy Control (`rtpproxy`) wire payload builder.
//!
//! Standard: Sippy RTPproxy Wire Protocol.

use crate::ast::RtpproxySpec;
use crate::builders::WireContext;
use alloc::format;
use alloc::vec::Vec;

/// Builds a `rtpproxy` wire payload from `spec` and `payload_bytes`.
pub fn build_rtpproxy_payload(
    _ctx: &WireContext<'_>,
    spec: &RtpproxySpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let cookie = spec.cookie.unwrap_or("12345");
    let mut cmd = "V";
    if spec.update {
        cmd = "U";
    }
    if spec.lookup {
        cmd = "L";
    }
    if spec.delete {
        cmd = "D";
    }
    if spec.info {
        cmd = "I";
    }
    if spec.record {
        cmd = "R";
    }
    if spec.query {
        cmd = "Q";
    }
    if spec.versioncmd {
        cmd = "V";
    }
    if let Some(c) = spec.cmd {
        cmd = c;
    }

    let mut msg = format!("{cookie} {cmd}");
    if let Some(cid) = spec.callid {
        msg.push(' ');
        msg.push_str(cid);
    }
    if let Some(ip) = spec.mediaip {
        msg.push_str(&format!(" {ip}"));
    }
    if let Some(port) = spec.mediaport {
        msg.push_str(&format!(" {port}"));
    }
    if let Some(ft) = spec.fromtag {
        msg.push(' ');
        msg.push_str(ft);
    }
    if let Some(tt) = spec.totag {
        msg.push(' ');
        msg.push_str(tt);
    }
    msg.push('\n');

    let mut out = Vec::with_capacity(msg.len() + payload_bytes.len());
    out.extend_from_slice(msg.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
