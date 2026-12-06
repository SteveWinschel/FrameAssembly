//! MACsec Key Agreement (MKA, IEEE 802.1X-2010 Section 11.11) Layer 2 wire builder.
//!
//! Synthesizes IEEE 802.1X-2010 MACsec Key Agreement (`mka`) frames transmitted over Ethernet II
//! (`EtherType = 0x888E`, EAPOL Version `3`, Packet Type `5` = EAPOL-MKA), addressed by default
//! to the IEEE 802.1X PAE group multicast MAC `01:80:C2:00:00:03`. Encodes the 4-byte EAPOL
//! header, the Basic Parameter Set (Key Server Priority, Key Server/Desired capability flags,
//! 8-byte SCI, 12-byte Actor MI, 32-bit MN, Algorithm Agility `0x0080C201`, 4-byte-padded CKN),
//! and the mandatory 20-byte ICV Indicator TLV.
//!
//! Canonical `.frasm` syntax:
//! `a -> b mka [prio <u8>] [ckn "<hex>"] [mi "<hex>"] [mn <u32>]`

use alloc::vec::Vec;

use crate::ast::MkaSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use crate::packet::build_ethernet_and_l2;

/// IEEE 802.1X PAE group multicast MAC address (`01:80:C2:00:00:03`).
const MKA_MCAST_MAC: [u8; 6] = [0x01, 0x80, 0xC2, 0x00, 0x00, 0x03];

/// Default Connectivity Association Key Name (`01020304`).
const DEFAULT_CKN: [u8; 4] = [0x01, 0x02, 0x03, 0x04];

/// Builds an IEEE 802.1X-2010 EAPOL-MKA payload (4-byte EAPOL header + MKPDU parameter sets).
pub fn build_mka_payload(ctx: &WireContext, spec: &MkaSpec, payload: &[u8]) -> Vec<u8> {
    let prio = spec.prio.unwrap_or(16);
    let mn = spec.mn.unwrap_or(1);

    let ckn_slice: &[u8] = match spec.ckn.as_deref() {
        Some([]) => &[0x00],
        Some(bytes) => &bytes[..bytes.len().min(32)],
        None => &DEFAULT_CKN,
    };

    let mut mi = [0xAA_u8; 12];
    if let Some(custom_mi) = spec.mi.as_deref() {
        mi = [0x00_u8; 12];
        let n = custom_mi.len().min(12);
        mi[..n].copy_from_slice(&custom_mi[..n]);
    }

    // Basic Parameter Set body length (unpadded): 8B SCI + 12B MI + 4B MN + 4B Alg + CKN.
    let bps_body_len = 28usize + ckn_slice.len();
    let pad_len = (4 - (bps_body_len % 4)) % 4;
    let total_mka_len = 4 + bps_body_len + pad_len + 20;

    let mut eapol = Vec::with_capacity(4 + total_mka_len + payload.len());
    // 4-byte EAPOL header: Version = 3 (802.1X-2010), Packet Type = 5 (EAPOL-MKA), Body Length.
    eapol.push(0x03);
    eapol.push(0x05);
    eapol.extend_from_slice(&(total_mka_len as u16).to_be_bytes());

    // Basic Parameter Set header (MKA Ver=3, Priority, KeyServer=1, Desired=1, Body Len).
    eapol.push(0x03);
    eapol.push(prio);
    let flags_and_len = 0xC000_u16 | ((bps_body_len as u16) & 0x0FFF);
    eapol.extend_from_slice(&flags_and_len.to_be_bytes());

    // 8-byte SCI (source MAC + port 0x0001), 12-byte MI, 4-byte MN, Algorithm Agility 00-80-C2-01.
    eapol.extend_from_slice(&ctx.src_mac);
    eapol.extend_from_slice(&0x0001_u16.to_be_bytes());
    eapol.extend_from_slice(&mi);
    eapol.extend_from_slice(&mn.to_be_bytes());
    eapol.extend_from_slice(&[0x00, 0x80, 0xC2, 0x01]);
    eapol.extend_from_slice(ckn_slice);
    eapol.resize(eapol.len() + pad_len, 0x00);

    // Mandatory Integrity Check Value Indicator Parameter Set (Type 255, Body Length 16 + 16B ICV).
    eapol.extend_from_slice(&[0xFF, 0x00, 0x00, 0x10]);
    eapol.extend_from_slice(&[0u8; 16]);

    if !payload.is_empty() {
        eapol.extend_from_slice(payload);
    }
    eapol
}

/// Builds a complete Ethernet II IEEE 802.1X-2010 MKA frame (`EtherType = 0x888E`).
///
/// # Errors
/// Returns `CompilerError::BackendError` if L2 framing fails.
pub fn build_mka_frame(
    ctx: &WireContext,
    spec: &MkaSpec,
    payload: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let pdu = build_mka_payload(ctx, spec, payload);
    let dst_mac = ctx.l2.dst_mac.unwrap_or(MKA_MCAST_MAC);
    Ok(build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x888E,
        &pdu,
    ))
}
