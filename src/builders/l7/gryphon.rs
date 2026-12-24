//! Dearborn Group Gryphon Protocol (`gryphon`) wire payload builder.
//!
//! Standard: DG Technologies Gryphon Communication Protocol (TCP 7000).

use alloc::vec::Vec;

use crate::ast::GryphonSpec;
use crate::builders::WireContext;

/// Default Gryphon trailing body bytes.
pub(crate) const DEFAULT_DATA: &[u8] = &[0x00, 0x00];

/// Builds a `gryphon` wire payload from `spec` and `payload_bytes`.
pub fn build_gryphon_payload(
    _ctx: &WireContext<'_>,
    spec: &GryphonSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let srcunit = spec.srcunit.unwrap_or(1);
    let srcchan = spec.srcchan.unwrap_or(0);
    let dstunit = spec.dstunit.unwrap_or(2);
    let dstchan = spec.dstchan.unwrap_or(0);
    let frametype = spec.frametype.unwrap_or(1);
    let reserved = spec.reserved.unwrap_or(0);
    let command = spec.command.unwrap_or(1);
    let context = spec.context.unwrap_or(0);
    let status = spec.status.unwrap_or(0);
    let priority = spec.priority.unwrap_or(0);
    let extra = spec.body.as_deref().unwrap_or(DEFAULT_DATA);

    let mut frame_body = Vec::with_capacity(6 + extra.len());
    match frametype {
        2 => {
            frame_body.push(command);
            frame_body.push(context);
            frame_body.extend_from_slice(&status.to_be_bytes());
            frame_body.extend_from_slice(extra);
        }
        4 => {
            frame_body.push(command);
            frame_body.push(priority);
            frame_body.extend_from_slice(extra);
        }
        _ => {
            frame_body.push(command);
            frame_body.push(context);
            frame_body.extend_from_slice(extra);
        }
    }

    let data_len = u16::try_from(frame_body.len()).unwrap_or(u16::MAX);
    let mut body = Vec::with_capacity(8 + frame_body.len() + payload_bytes.len());
    body.push(srcunit);
    body.push(srcchan);
    body.push(dstunit);
    body.push(dstchan);
    body.extend_from_slice(&data_len.to_be_bytes());
    body.push(frametype);
    body.push(reserved);
    body.extend_from_slice(&frame_body);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
