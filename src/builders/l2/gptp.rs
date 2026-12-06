//! Generalized Precision Time Protocol (gPTP, IEEE 802.1AS) Layer 2 wire frame builder.
//!
//! Synthesizes IEEE 802.1AS Generalized Precision Time Protocol (`gptp`) frames directly over
//! Ethernet II (`EtherType = 0x88F7`) addressed by default to the peer-delay multicast address
//! `01:80:C2:00:00:0E`. Every message encodes `majorSdoId = 0x1` in the upper nibble of byte `0`
//! and `versionPTP = 2` in byte `1`, supporting Two-Step `sync` (`0x10`, 44B), `followup`
//! (`0x18`, 76B with IEEE 802.1AS Follow_Up Information TLV), `pdelayreq` (`0x12`, 54B),
//! `pdelayresp` (`0x13`, 54B), and `announce` (`0x1B`, 64B).
//!
//! Canonical `.frasm` syntax:
//! `a -> b gptp [sync|followup|pdelayreq|pdelayresp|announce] [domain <u8>] [seqid <u16>] [clockid <u64>]`

use crate::ast::*;
use crate::builders::WireContext;
use crate::error::CompilerError;
use crate::packet::build_ethernet_and_l2;
use alloc::vec::Vec;

/// Default 64-bit IEEE EUI-64 `ClockIdentity` encoded when `clockid` is omitted.
pub(crate) const DEFAULT_GPTP_CLOCK_ID: u64 = 0x0000_00FF_FE00_0001;

/// Prefix bytes of the 32-byte IEEE 802.1AS Follow_Up Information Organization Extension TLV.
pub(crate) const GPTP_FOLLOWUP_TLV_PREFIX: [u8; 10] = [
    0x00, 0x03, // tlvType: Organization extension (0x0003)
    0x00, 0x1C, // lengthField: 28
    0x00, 0x80, 0xC2, // organizationId: IEEE 802.1 (00:80:C2)
    0x00, 0x00, 0x01, // organizationSubType: Follow_Up information TLV (1)
];

/// Builds an IEEE 802.1AS gPTP PDU payload (excluding Ethernet II header).
pub fn build_gptp_payload(spec: &GptpSpec<'_>, payload: &[u8]) -> Vec<u8> {
    let msg_norm = spec
        .msg_type
        .unwrap_or("sync")
        .trim()
        .to_ascii_lowercase()
        .replace(['_', '-'], "");
    let (msg_code, fixed_len, ctrl, flags): (u8, usize, u8, u16) = match msg_norm.as_str() {
        "followup" => (0x08, 76, 0x02, 0x0000),
        "pdelayreq" => (0x02, 54, 0x05, 0x0000),
        "pdelayresp" => (0x03, 54, 0x05, 0x0000),
        "announce" => (0x0B, 64, 0x05, 0x0000),
        _ => (0x00, 44, 0x00, 0x0200),
    };

    let clock_id = spec.clock_id.unwrap_or(DEFAULT_GPTP_CLOCK_ID);
    let clock_bytes = clock_id.to_be_bytes();
    let msg_len = fixed_len
        .saturating_add(payload.len())
        .min(usize::from(u16::MAX)) as u16;

    let mut pkt = Vec::with_capacity(fixed_len.saturating_add(payload.len()));
    pkt.push(0x10 | (msg_code & 0x0F)); // majorSdoId = 0x1 (gPTP Domain)
    pkt.push(0x02); // versionPTP = 2
    pkt.extend_from_slice(&msg_len.to_be_bytes());
    pkt.push(spec.domain.unwrap_or(0));
    pkt.push(0); // reserved1
    pkt.extend_from_slice(&flags.to_be_bytes());
    pkt.extend_from_slice(&[0_u8; 12]); // correctionField (8B) + messageTypeSpecific (4B)
    pkt.extend_from_slice(&clock_bytes);
    pkt.extend_from_slice(&1_u16.to_be_bytes()); // sourcePortId = 1
    pkt.extend_from_slice(&spec.seq_id.unwrap_or(1).to_be_bytes());
    pkt.push(ctrl);
    pkt.resize(44, 0); // logMessageInterval (1B) + origin/request timestamp (10B)

    if msg_code == 0x08 {
        // IEEE 802.1AS §11.4.4.3 Follow_Up Information TLV (bytes 44..76)
        pkt.extend_from_slice(&GPTP_FOLLOWUP_TLV_PREFIX);
        pkt.resize(fixed_len, 0);
    } else if msg_code == 0x0B {
        // IEEE 802.1AS §10.6.2 Announce body defaults (bytes 44..64)
        pkt.extend_from_slice(&37_u16.to_be_bytes()); // currentUtcOffset
        pkt.push(0); // reserved
        pkt.push(128); // grandmasterPriority1
        pkt.push(248); // grandmasterClockClass
        pkt.push(0xFE); // grandmasterClockAccuracy
        pkt.extend_from_slice(&0xFFFF_u16.to_be_bytes()); // offsetScaledLogVariance
        pkt.push(128); // grandmasterPriority2
        pkt.extend_from_slice(&clock_bytes); // grandmasterIdentity
        pkt.extend_from_slice(&[0_u8; 2]); // stepsRemoved
        pkt.push(0xA0); // timeSource: INTERNAL_OSCILLATOR
    } else {
        pkt.resize(fixed_len, 0);
    }

    if !payload.is_empty() {
        pkt.extend_from_slice(payload);
    }
    pkt
}

/// Builds a complete IEEE 802.3 Ethernet II IEEE 802.1AS gPTP frame (`EtherType = 0x88F7`).
///
/// # Errors
/// Returns `CompilerError::BackendError` if L2 framing encounters invalid context constraints.
pub fn build_gptp_frame(
    ctx: &WireContext,
    spec: &GptpSpec<'_>,
    payload: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let pdu = build_gptp_payload(spec, payload);
    let dst_mac = ctx
        .l2
        .dst_mac
        .unwrap_or([0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E]);
    Ok(build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x88F7,
        &pdu,
    ))
}
