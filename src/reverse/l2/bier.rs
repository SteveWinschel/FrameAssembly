//! Bit Index Explicit Replication (BIER, RFC 8296) (`bier`) reverse decompiler.
//!
//! Standard: RFC 8296 (EtherType 0xAB37 non-MPLS / MPLS BIFT).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, bytes_to_hex_lower};

/// Attempts to dissect a `bier` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_bier(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::bier::DEFAULT_BODY;
    let body = payload.get(..def.len())?;
    if body.get(20..) != def.get(20..) || (body[8] & 0x3F) != 0 {
        return None;
    }
    let bift_word = u32::from_be_bytes(body.get(0..4)?.try_into().ok()?);
    let biftid = (bift_word >> 12) & 0x000F_FFFF;
    let tcval = ((bift_word >> 9) & 0x07) as u8;
    let sbit = ((bift_word >> 8) & 0x01) != 0;
    let bierttl = (bift_word & 0xFF) as u8;

    let hdr_word = u32::from_be_bytes(body.get(4..8)?.try_into().ok()?);
    let nibble = ((hdr_word >> 28) & 0x0F) as u8;
    let ver = ((hdr_word >> 24) & 0x0F) as u8;
    let bsl = ((hdr_word >> 20) & 0x0F) as u8;
    let entropy = hdr_word & 0x000F_FFFF;

    let oam = (body[8] >> 6) & 0x03;
    let proto = body[9];
    let bfirid = u16::from_be_bytes(body.get(10..12)?.try_into().ok()?);
    let bs = body.get(12..20)?;

    let mut tokens = String::from("bier");
    if biftid != 1 {
        let _ = write!(tokens, " biftid {biftid}");
    }
    if tcval != 0 {
        let _ = write!(tokens, " tcval {tcval}");
    }
    if sbit {
        tokens.push_str(" sbit");
    }
    if bierttl != 0 {
        let _ = write!(tokens, " bierttl {bierttl}");
    }
    if nibble != 5 {
        let _ = write!(tokens, " nibble {nibble}");
    }
    if ver != 0 {
        let _ = write!(tokens, " ver {ver}");
    }
    if bsl != 0 {
        let _ = write!(tokens, " bsl {bsl}");
    }
    if entropy != 0x10004 {
        let _ = write!(tokens, " entropy {entropy}");
    }
    if oam != 0 {
        let _ = write!(tokens, " oam {oam}");
    }
    if proto != 1 {
        let _ = write!(tokens, " proto {proto}");
    }
    if bfirid != 0 {
        let _ = write!(tokens, " bfirid {bfirid}");
    }
    if let Some(last_nz) = bs.iter().rposition(|&b| b != 0) {
        let _ = write!(
            tokens,
            " bitstring \"{}\"",
            bytes_to_hex_lower(&bs[..=last_nz])
        );
    }
    Some(ProtocolDissection {
        protocol: Protocol::Bier,
        tokens,
        residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
