//! Deutsche Börse Enhanced Cash Trading Interface 10.0 (XTI) (`xti`) wire payload builder.
//!
//! Standard: Deutsche Börse T7 Enhanced Cash Trading Interface 10.0 (XTI).

use alloc::vec::Vec;

use crate::ast::XtiSpec;
use crate::builders::WireContext;

/// Default zero-modifier `xti` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x10, 0x00, 0x00, 0x00, 0x1b, 0x27, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds an `xti` wire payload from `spec` and `payload_bytes`.
pub fn build_xti_payload(_ctx: &WireContext<'_>, spec: &XtiSpec, payload_bytes: &[u8]) -> Vec<u8> {
    if *spec == XtiSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let templateid = spec.templateid.unwrap_or(10011);
    let msgseqnum = spec.msgseqnum.unwrap_or(0);
    let sessionid = spec.sessionid.unwrap_or(0);
    let applsubid = spec.applsubid.unwrap_or(0);
    let partitionid = spec.partitionid.unwrap_or(0);
    let applid = spec.applid.unwrap_or(0);
    let heartbtint = spec.heartbtint.unwrap_or(30000);
    let sendercompid = spec.sendercompid.unwrap_or(0);
    let clordid = spec.clordid.unwrap_or(0);
    let securityid = spec.securityid.unwrap_or(0);
    let has_extended = msgseqnum != 0
        || sessionid != 0
        || applsubid != 0
        || partitionid != 0
        || applid != 0
        || heartbtint != 30000
        || sendercompid != 0
        || clordid != 0
        || securityid != 0;

    let min_len = if has_extended { 56usize } else { 16usize };
    let target_len = match spec.bodylen {
        Some(len) if (len as usize) > min_len => (len as usize).min(65536),
        _ => min_len,
    };

    let mut frame = alloc::vec![0u8; target_len];
    frame[0..4].copy_from_slice(&(target_len as u32).to_le_bytes());
    frame[4..6].copy_from_slice(&templateid.to_le_bytes());
    if let Some(ref net_id) = spec.networkmsgid {
        let copy_len = net_id.len().min(8);
        frame[6..6 + copy_len].copy_from_slice(&net_id[..copy_len]);
    }
    if has_extended {
        frame[16..20].copy_from_slice(&msgseqnum.to_le_bytes());
        frame[20..24].copy_from_slice(&sessionid.to_le_bytes());
        frame[24..28].copy_from_slice(&applsubid.to_le_bytes());
        frame[28..30].copy_from_slice(&partitionid.to_le_bytes());
        frame[30] = applid;
        frame[32..36].copy_from_slice(&heartbtint.to_le_bytes());
        frame[36..40].copy_from_slice(&sendercompid.to_le_bytes());
        frame[40..48].copy_from_slice(&clordid.to_le_bytes());
        frame[48..56].copy_from_slice(&securityid.to_le_bytes());
    }
    frame.extend_from_slice(payload_bytes);
    frame
}
