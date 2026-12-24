//! GigE Vision Control Protocol (GVCP) (`gvcp`) wire payload builder.
//!
//! Standard: AIA GigE Vision 2.x (UDP `3956`).

use crate::ast::GvcpSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Maps a GVCP command keyword or numeric string to its command code (`is_ack` shifts +1).
fn parse_cmd(val: &str) -> u16 {
    match val {
        "discovery" => 0x0002,
        "forceip" => 0x0004,
        "packetresend" => 0x0040,
        "readreg" => 0x0080,
        "writereg" => 0x0082,
        "readmem" => 0x0084,
        "writemem" => 0x0086,
        other => other.parse::<u16>().unwrap_or(0x0002),
    }
}

/// Builds a `gvcp` wire payload from `spec` and `payload_bytes`.
pub fn build_gvcp_payload(
    _ctx: &WireContext<'_>,
    spec: &GvcpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let is_ack = spec.isack.unwrap_or(false) || spec.status.is_some_and(|s| s != 0);
    let base_cmd = spec.cmd.map_or(0x0002, parse_cmd);
    let cmd = if is_ack && base_cmd.is_multiple_of(2) {
        base_cmd + 1
    } else {
        base_cmd
    };
    let reqid = spec.reqid.unwrap_or(1);

    let mut body = Vec::new();
    if let Some(d) = spec.data.as_deref().filter(|b| !b.is_empty()) {
        body.extend_from_slice(d);
    } else if matches!(base_cmd, 0x0080) || (spec.regaddr.is_some() && matches!(base_cmd, 0x0002)) {
        body.extend_from_slice(&spec.regaddr.unwrap_or(0).to_be_bytes());
    } else if matches!(base_cmd, 0x0082) {
        body.extend_from_slice(&spec.regaddr.unwrap_or(0).to_be_bytes());
        body.extend_from_slice(&spec.regval.unwrap_or(0).to_be_bytes());
    } else if matches!(base_cmd, 0x0084) {
        body.extend_from_slice(&spec.regaddr.unwrap_or(0).to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes());
        body.extend_from_slice(&spec.memcount.unwrap_or(4).to_be_bytes());
    } else if matches!(base_cmd, 0x0086) {
        body.extend_from_slice(&spec.regaddr.unwrap_or(0).to_be_bytes());
    } else if spec.regval.is_some() {
        body.extend_from_slice(&spec.regaddr.unwrap_or(0).to_be_bytes());
        body.extend_from_slice(&spec.regval.unwrap_or(0).to_be_bytes());
    }

    let mut out = Vec::with_capacity(8 + body.len() + payload_bytes.len());
    if is_ack {
        out.extend_from_slice(&spec.status.unwrap_or(0).to_be_bytes());
    } else {
        out.push(spec.key.unwrap_or(0x42));
        out.push(spec.flags.unwrap_or(0x11));
    }
    out.extend_from_slice(&cmd.to_be_bytes());
    out.extend_from_slice(&(body.len().min(usize::from(u16::MAX)) as u16).to_be_bytes());
    out.extend_from_slice(&reqid.to_be_bytes());
    out.extend_from_slice(&body);
    out.extend_from_slice(payload_bytes);
    out
}
