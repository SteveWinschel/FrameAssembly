//! MACsec Key Agreement (`mka`, IEEE 802.1X-2010) Layer 2 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for IEEE 802.1X-2010
//! MACsec Key Agreement (`mka`, `EtherType = 0x888E`, EAPOL Packet Type `5`) frames. It
//! extracts Key Server Priority (`prio`), CAK Name (`ckn`), Actor Member Identifier (`mi`), and
//! Actor Message Number (`mn`) from the MKPDU Basic Parameter Set while eliding default values
//! and preserving trailing bytes cleanly in `residual_payload`.

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, be_u16, be_u32, push_if, sd};

/// Default CAK Name emitted when `ckn` is omitted in `.frasm`.
const DEFAULT_CKN: [u8; 4] = [0x01, 0x02, 0x03, 0x04];

/// Appends a lowercase hex-encoded byte slice under `key "<hex>"`.
fn push_hex_bytes(out: &mut String, key: &str, bytes: &[u8]) {
    let _ = write!(out, " {key} \"");
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out.push('"');
}

/// Decompiles an EAPOL-MKA (`0x888E`, EAPOL Type `5`) PDU starting at the 4-byte EAPOL header.
pub(crate) fn dissect_mka(b: &[u8]) -> Option<ProtocolDissection> {
    if b.len() < 36 || b[1] != 5 {
        return None;
    }
    let eapol_len = usize::from(be_u16(b, 2));
    let end = 4usize.checked_add(eapol_len)?;
    if eapol_len < 32 || end > b.len() {
        return None;
    }
    let mka = b.get(4..end)?;
    let prio = mka[1];
    let bps_body_len = usize::from(be_u16(mka, 2) & 0x0FFF);
    let ckn_end = 4usize.checked_add(bps_body_len)?;
    if bps_body_len < 28 || ckn_end > mka.len() {
        return None;
    }

    let mi = mka.get(12..24)?;
    let mn = be_u32(mka, 24);
    let ckn = mka.get(32..ckn_end)?;

    let mut tokens = String::from("mka");
    push_if(&mut tokens, "prio", prio, 16);
    if ckn != DEFAULT_CKN {
        push_hex_bytes(&mut tokens, "ckn", ckn);
    }
    if mi != [0xAA_u8; 12] {
        push_hex_bytes(&mut tokens, "mi", mi);
    }
    push_if(&mut tokens, "mn", mn, 1);

    let residual = b.get(end..)?.to_vec();
    Some(sd(Protocol::Mka, tokens, residual))
}
