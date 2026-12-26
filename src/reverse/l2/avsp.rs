//! Arista Vendor Specific Protocol (`avsp`) reverse decompiler.
//!
//! Standard: Arista Metamako / EOS AVSP Timestamping Trailer/Header (EtherType 0xD28B).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, bytes_to_hex_lower};

/// Attempts to dissect an `avsp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_avsp(payload: &[u8]) -> Option<ProtocolDissection> {
    let hdr = payload.get(..46)?;
    let subtype = u16::from_be_bytes(hdr.get(0..2)?.try_into().ok()?);
    let tsver = hdr[2];
    let tai = hdr[3];
    if tai > 1 {
        return None;
    }
    let sec = u64::from_be_bytes(hdr.get(4..12)?.try_into().ok()?);
    let nsec = u32::from_be_bytes(hdr.get(12..16)?.try_into().ok()?);
    let deviceid = u32::from_be_bytes(hdr.get(16..20)?.try_into().ok()?);
    let portid = u16::from_be_bytes(hdr.get(20..22)?.try_into().ok()?);
    let hw_slice = hdr.get(22..46)?;

    let mut tokens = String::from("avsp");
    if subtype != 1 {
        let _ = write!(tokens, " subtype {subtype}");
    }
    if tsver != 0 {
        let _ = write!(tokens, " tsver {tsver}");
    }
    if tai != 0 {
        let _ = write!(tokens, " tai {tai}");
    }
    if sec != 0 {
        let _ = write!(tokens, " sec {sec}");
    }
    if nsec != 0 {
        let _ = write!(tokens, " nsec {nsec}");
    }
    if deviceid != 0 {
        let _ = write!(tokens, " deviceid {deviceid}");
    }
    if portid != 0 {
        let _ = write!(tokens, " portid {portid}");
    }
    if let Some(last_nz) = hw_slice.iter().rposition(|&b| b != 0) {
        let _ = write!(
            tokens,
            " hwinfo \"{}\"",
            bytes_to_hex_lower(&hw_slice[..=last_nz])
        );
    }
    Some(ProtocolDissection {
        protocol: Protocol::Avsp,
        tokens,
        residual_payload: payload.get(46..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
