//! Generalized Precision Time Protocol (`gptp`, IEEE 802.1AS) Layer 2 decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for IEEE 802.1AS Generalized
//! Precision Time Protocol (`gptp`, EtherType `0x88F7`) frames. It requires `majorSdoId = 0x1`
//! and `versionPTP = 2`, extracts `sync`, `followup` (accounting for the 32-byte IEEE 802.1AS
//! Follow_Up Information TLV), `pdelayreq`, `pdelayresp`, and `announce` along with `domain`,
//! `seqid`, and 64-bit `clockid`.

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l2::gptp::{DEFAULT_GPTP_CLOCK_ID, GPTP_FOLLOWUP_TLV_PREFIX};
use crate::reverse::{ProtocolDissection, be_u16, be_u64, push_hex, push_if, sd};

/// Decompiles an IEEE 802.1AS `gptp` Ethernet payload (`EtherType = 0x88F7`) into `.frasm`.
pub(crate) fn dissect_gptp(b: &[u8]) -> Option<ProtocolDissection> {
    if b.len() < 44 || (*b.first()? >> 4) != 0x01 || (*b.get(1)? & 0x0F) != 2 {
        return None;
    }
    let msg_code = *b.first()? & 0x0F;
    let (kw, fixed_len): (&str, usize) = match msg_code {
        0x00 => ("", 44),
        0x08 => {
            let has_fup_tlv = b.len() >= 76
                && b.get(44..54) == Some(GPTP_FOLLOWUP_TLV_PREFIX.as_slice());
            (" followup", if has_fup_tlv { 76 } else { 44 })
        }
        0x02 => (" pdelayreq", 54),
        0x03 => (" pdelayresp", 54),
        0x0B => (" announce", 64),
        _ => return None,
    };

    if b.len() < fixed_len || usize::from(be_u16(b, 2)) != b.len() {
        return None;
    }

    let domain = *b.get(4)?;
    let seq_id = be_u16(b, 30);
    let clock_id = be_u64(b, 20);

    let mut t = String::from("gptp");
    t.push_str(kw);
    push_if(&mut t, "domain", domain, 0);
    push_if(&mut t, "seqid", seq_id, 1);
    push_hex(&mut t, "clockid", clock_id, DEFAULT_GPTP_CLOCK_ID, 16);

    let rem = b.get(fixed_len..)?.to_vec();
    Some(sd(Protocol::Gptp, t, rem))
}
