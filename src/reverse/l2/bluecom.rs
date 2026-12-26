//! Bachmann bluecom Real-Time Ethernet (`bluecom`) reverse decompiler.
//!
//! Standard: Bachmann bluecom Real-Time Ethernet (EtherType 0x892D).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, bytes_to_hex_lower};

/// Attempts to dissect a `bluecom` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_bluecom(payload: &[u8]) -> Option<ProtocolDissection> {
    let hdr = payload.get(..46)?;
    if hdr[7] != 0 {
        return None;
    }
    let version = hdr[0];
    let format = hdr[1];
    let protflags = hdr[2];
    let segcode = hdr[3];
    let blocknb = u16::from_be_bytes(hdr.get(4..6)?.try_into().ok()?);
    let auth = hdr[6];
    let sourceid = u16::from_be_bytes(hdr.get(8..10)?.try_into().ok()?);
    let destid = u16::from_be_bytes(hdr.get(10..12)?.try_into().ok()?);
    let data = hdr.get(12..46)?;

    let mut tokens = String::from("bluecom");
    if version != 1 {
        let _ = write!(tokens, " version {version}");
    }
    if format != 0 {
        let _ = write!(tokens, " format {format}");
    }
    if protflags != 0 {
        let _ = write!(tokens, " protflags {protflags}");
    }
    if blocknb != 0 {
        let _ = write!(tokens, " blocknb {blocknb}");
    }
    if segcode != 0 {
        let _ = write!(tokens, " segcode {segcode}");
    }
    if auth != 0 {
        let _ = write!(tokens, " auth {auth}");
    }
    if sourceid != 0 {
        let _ = write!(tokens, " sourceid {sourceid}");
    }
    if destid != 0 {
        let _ = write!(tokens, " destid {destid}");
    }
    if let Some(last_nz) = data.iter().rposition(|&b| b != 0) {
        let _ = write!(
            tokens,
            " data \"{}\"",
            bytes_to_hex_lower(&data[..=last_nz])
        );
    }
    Some(ProtocolDissection {
        protocol: Protocol::Bluecom,
        tokens,
        residual_payload: payload.get(46..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
