//! Fibre Channel over Ethernet (`fcoe`, T11 FC-BB-5) Layer 2 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for T11 FC-BB-5 Fibre Channel
//! over Ethernet (`fcoe`, `EtherType = 0x8906`) encapsulation frames. It validates FCoE header
//! and trailer lengths, extracts Start-of-Frame (`sof`), End-of-Frame (`eof`), 24-bit `did` and
//! `sid`, and 16-bit `oxid`, strips FC fill bytes cleanly, and preserves encapsulated FC payload
//! bytes in `residual_payload`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, be_u16, push_hex, sd};

/// Decompiles a T11 FC-BB-5 `fcoe` frame (`EtherType = 0x8906`) into [`ProtocolDissection`].
pub(crate) fn dissect_fcoe(b: &[u8]) -> Option<ProtocolDissection> {
    // Minimum FCoE PDU: 14B FCoE hdr + 24B FC hdr + 4B FC payload + 4B CRC + 4B FCoE trailer = 50B.
    if b.len() < 46 || (b[0] >> 4) != 0 {
        return None;
    }
    let fc_payload_end = b.len().checked_sub(8)?;
    if fc_payload_end < 38 {
        return None;
    }

    let sof = b[13];
    let eof = b[b.len() - 4];
    let did = (u32::from(b[15]) << 16) | (u32::from(b[16]) << 8) | u32::from(b[17]);
    let sid = (u32::from(b[19]) << 16) | (u32::from(b[20]) << 8) | u32::from(b[21]);
    let oxid = be_u16(b, 30);
    let fill_len = usize::from(b[25] & 0x03);

    let fc_payload = b.get(38..fc_payload_end)?;
    let residual = if fill_len == 0 && fc_payload == [0u8; 4] {
        Vec::new()
    } else if fill_len <= fc_payload.len() {
        fc_payload.get(..fc_payload.len() - fill_len)?.to_vec()
    } else {
        fc_payload.to_vec()
    };

    let mut tokens = String::from("fcoe");
    push_hex(&mut tokens, "sof", u64::from(sof), 0x2E, 2);
    push_hex(&mut tokens, "eof", u64::from(eof), 0x42, 2);
    push_hex(&mut tokens, "did", u64::from(did), 0x010101, 6);
    push_hex(&mut tokens, "sid", u64::from(sid), 0x020202, 6);
    push_hex(&mut tokens, "oxid", u64::from(oxid), 0x1234, 4);

    Some(sd(Protocol::Fcoe, tokens, residual))
}
