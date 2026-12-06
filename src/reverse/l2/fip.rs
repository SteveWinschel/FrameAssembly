//! FCoE Initialization Protocol (`fip`, T11 FC-BB-5) Layer 2 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for T11 FC-BB-5 FCoE
//! Initialization Protocol (`fip`, `EtherType = 0x8914`) control frames. It validates the
//! 10-byte FIP header and descriptor list length, classifies `vlanreq`, `vlanrep`, `sol`, `adv`,
//! and `flogi` operations, decodes MAC Address (`fcfmac`) and VLAN ID (`vlanid`) descriptors,
//! elides default field values, and preserves trailing bytes in `residual_payload`.

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, be_u16, format_mac_lower, mac_at, push_if, sd};

/// Decompiles a T11 FC-BB-5 `fip` frame (`EtherType = 0x8914`) into [`ProtocolDissection`].
pub(crate) fn dissect_fip(b: &[u8], src_mac: [u8; 6]) -> Option<ProtocolDissection> {
    if b.len() < 10 || (b[0] >> 4) != 1 {
        return None;
    }
    let opcode = be_u16(b, 2);
    let subcode = b[5];
    let desc_words = usize::from(be_u16(b, 6));
    let desc_bytes = desc_words.checked_mul(4)?;
    let desc_end = 10usize.checked_add(desc_bytes)?;
    if desc_end > b.len() {
        return None;
    }

    let mode_kw = match (opcode, subcode) {
        (0x0004, 0x01) => "vlanreq",
        (0x0004, 0x02) => "vlanrep",
        (0x0001, 0x01) => "sol",
        (0x0001, 0x02) => "adv",
        (0x0002, 0x01) => "flogi",
        _ => return None,
    };

    let mut fcf_mac: Option<[u8; 6]> = None;
    let mut vlan_id: Option<u16> = None;
    let mut pos = 10usize;
    while pos + 2 <= desc_end {
        let dtype = b[pos];
        let dwords = usize::from(b[pos + 1]);
        let dlen = dwords.checked_mul(4)?;
        if dlen < 4 || pos + dlen > desc_end {
            break;
        }
        match dtype {
            2 if dlen >= 8 && fcf_mac.is_none() => {
                fcf_mac = Some(mac_at(b, pos + 2));
            }
            14 if dlen >= 4 && vlan_id.is_none() => {
                vlan_id = Some(be_u16(b, pos + 2) & 0x0FFF);
            }
            _ => {}
        }
        pos += dlen;
    }

    let mut tokens = String::from("fip");
    if mode_kw != "vlanreq" {
        tokens.push(' ');
        tokens.push_str(mode_kw);
    }
    if let Some(mac) = fcf_mac
        && mac != src_mac
    {
        let _ = write!(tokens, " fcfmac {}", format_mac_lower(mac));
    }
    if let Some(vid) = vlan_id {
        let default_vid = if mode_kw == "vlanrep" { 100 } else { u16::MAX };
        push_if(&mut tokens, "vlanid", vid, default_vid);
    }

    let residual = b.get(desc_end..)?.to_vec();
    Some(sd(Protocol::Fip, tokens, residual))
}
