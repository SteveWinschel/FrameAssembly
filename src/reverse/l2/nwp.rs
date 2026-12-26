//! Neighborhood Watch Protocol (`nwp`) reverse decompiler.
//!
//! Standard: Neighborhood Watch Protocol (EtherType 0xC0DF, Wireshark packet-nwp.c).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, bytes_to_hex_lower, escape_frasm_string};

/// Attempts to dissect an `nwp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_nwp(payload: &[u8]) -> Option<ProtocolDissection> {
    let body = payload.get(..46)?;
    let version = body[0];
    let msgtype = body[1];
    let hidcount = body[2];
    let haddrlen = body[3];
    let hid_raw = body.get(4..30)?;
    let hid_end = hid_raw
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(hid_raw.len());
    let hid = core::str::from_utf8(&hid_raw[..hid_end]).ok()?;
    let haddr = body.get(30..46)?;

    let mut tokens = String::from("nwp");
    if version != 0 {
        let _ = write!(tokens, " version {version}");
    }
    if msgtype != 1 {
        let _ = write!(tokens, " msgtype {msgtype}");
    }
    if hidcount != 0 {
        let _ = write!(tokens, " hidcount {hidcount}");
    }
    if haddrlen != 6 {
        let _ = write!(tokens, " haddrlen {haddrlen}");
    }
    if !hid.is_empty() {
        let _ = write!(tokens, " hid \"{}\"", escape_frasm_string(hid));
    }
    if let Some(last_nz) = haddr.iter().rposition(|&b| b != 0) {
        let _ = write!(
            tokens,
            " haddr \"{}\"",
            bytes_to_hex_lower(&haddr[..=last_nz])
        );
    }
    Some(ProtocolDissection {
        protocol: Protocol::Nwp,
        tokens,
        residual_payload: payload.get(46..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
