//! IEEE 802.3ah / Clause 57 Ethernet OAM (`efmoam`) Layer 2 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for IEEE 802.3 Clause 57
//! Slow Protocols Ethernet in the First Mile OAM (`efmoam`, `EtherType = 0x8809`,
//! `Subtype = 0x03`) frames. It decodes OAMPDU opcode (`info`, `event`, `varreq`, `varresp`,
//! `loopback`), 16-bit `flags`, and configuration `revision`, strips trailing zero-padding after
//! the fixed body up to 46 bytes, and preserves trailing bytes in `residual_payload`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, be_u16, push_hex, push_if, sd};

/// Decompiles an IEEE 802.3ah Slow Protocols OAMPDU (`0x8809`, `Subtype = 0x03`) into [`ProtocolDissection`].
pub(crate) fn dissect_efmoam(b: &[u8]) -> Option<ProtocolDissection> {
    if b.len() < 4 || b[0] != 0x03 {
        return None;
    }
    let flags = be_u16(b, 1);
    let code = b[3];
    let (mode_kw, fixed_end, rev): (&str, usize, u16) = match code {
        0x00 => {
            let r = if b.len() >= 9 && b[4] == 0x01 && b[5] >= 5 {
                be_u16(b, 7)
            } else {
                1
            };
            // Walk Info TLVs up to End TLV `0x00` to find exact fixed end.
            let mut pos = 4usize;
            while pos < b.len() {
                let t = b[pos];
                if t == 0x00 {
                    pos += 1;
                    break;
                }
                let Some(&tlen) = b.get(pos + 1) else {
                    break;
                };
                let l = usize::from(tlen);
                if l < 2 || pos + l > b.len() {
                    break;
                }
                pos += l;
            }
            ("info", pos, r)
        }
        0x01 => {
            let r = if b.len() >= 6 { be_u16(b, 4) } else { 1 };
            ("event", 7.min(b.len()), r)
        }
        0x02 => {
            let r = if b.len() >= 8 { be_u16(b, 6) } else { 1 };
            ("varreq", 9.min(b.len()), r)
        }
        0x03 => {
            let r = if b.len() >= 8 { be_u16(b, 6) } else { 1 };
            ("varresp", 10.min(b.len()), r)
        }
        0x04 => ("loopback", 5.min(b.len()), 1),
        _ => return None,
    };

    let mut tokens = String::from("efmoam");
    if mode_kw != "info" {
        tokens.push(' ');
        tokens.push_str(mode_kw);
    }
    push_hex(&mut tokens, "flags", u64::from(flags), 0x0050, 4);
    if code != 0x04 {
        push_if(&mut tokens, "revision", rev, 1);
    }

    let residual = if b.len() >= 46
        && fixed_end <= 46
        && b.get(fixed_end..46)
            .is_some_and(|pad| pad.iter().all(|&x| x == 0))
    {
        b.get(46..)?.to_vec()
    } else if b
        .get(fixed_end..)
        .is_some_and(|rest| rest.iter().all(|&x| x == 0))
    {
        Vec::new()
    } else {
        b.get(fixed_end..)?.to_vec()
    };

    Some(sd(Protocol::Efmoam, tokens, residual))
}
