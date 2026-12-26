//! Fortinet FGCP Cluster HeartBeat (`fgcphb`) reverse decompiler.
//!
//! Standard: Fortinet FortiGate Cluster Protocol HeartBeat (EtherType 0x8890).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, bytes_to_hex_lower, escape_frasm_string};

/// Attempts to dissect a `fgcphb` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_fgcphb(payload: &[u8]) -> Option<ProtocolDissection> {
    let hdr = payload.get(..128)?;
    let magic = u16::from_be_bytes(hdr.get(0..2)?.try_into().ok()?);
    let mode = hdr[2];
    let flags = hdr[3];
    let group_raw = hdr.get(4..36)?;
    let group_end = group_raw
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(group_raw.len());
    let group_str = core::str::from_utf8(&group_raw[..group_end]).ok()?;
    let groupid = u16::from_be_bytes(hdr.get(36..38)?.try_into().ok()?);
    let extra = hdr.get(38..128)?;

    let mut tokens = String::from("fgcphb");
    if magic != 0 {
        let _ = write!(tokens, " magic {magic}");
    }
    if mode != 0 {
        let _ = write!(tokens, " mode {mode}");
    }
    if flags != 0 {
        let _ = write!(tokens, " flags {flags}");
    }
    if !group_str.is_empty() {
        let _ = write!(tokens, " groupname \"{}\"", escape_frasm_string(group_str));
    }
    if groupid != 0 {
        let _ = write!(tokens, " groupid {groupid}");
    }
    if let Some(last_nz) = extra.iter().rposition(|&b| b != 0) {
        let _ = write!(
            tokens,
            " body \"{}\"",
            bytes_to_hex_lower(&extra[..=last_nz])
        );
    }
    Some(ProtocolDissection {
        protocol: Protocol::Fgcphb,
        tokens,
        residual_payload: payload.get(128..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
