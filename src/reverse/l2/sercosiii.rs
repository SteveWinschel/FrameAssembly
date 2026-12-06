//! SERCOS III Industrial Real-Time Ethernet (`sercosiii`, IEC 61158-4-16) Layer 2 decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for SERCOS III V1.1
//! (`sercosiii`, EtherType `0x88CD`) telegrams. It validates the 6-byte Master Synchronization
//! Telegram (`MST`) header, extracts the telegram type (`mst`, `mdt`, or `at`), Communication
//! Phase (`phase` `0..=4`), and 3-bit cycle counter (`cyclecnt`), and elides phase-specific
//! default zero-padded cyclic/service data bodies for exact roundtrip decompilation.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::builders::l2::sercosiii::default_sercosiii_body_len;
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Decompiles a SERCOS III V1.1 Ethernet payload (`EtherType = 0x88CD`) into `.frasm`.
pub(crate) fn dissect_sercosiii(b: &[u8]) -> Option<ProtocolDissection> {
    if b.len() < 6 {
        return None;
    }
    let tel = *b.first()?;
    let phase_field = *b.get(1)?;
    let phase = phase_field & 0x0F;
    if phase > 4 {
        return None;
    }
    let cycle_cnt = (phase_field >> 4) & 0x07;

    let kw = if (tel & 0x40) != 0 {
        " at"
    } else if (tel & 0x0F) != 0 {
        " mdt"
    } else {
        ""
    };

    let mut t = String::from("sercosiii");
    t.push_str(kw);
    push_if(&mut t, "phase", phase, 4);
    push_if(&mut t, "cyclecnt", cycle_cnt, 0);

    let body = b.get(6..)?;
    let def_len = default_sercosiii_body_len(tel, phase);
    let rem = if body.len() == def_len && body.iter().all(|&x| x == 0) {
        Vec::new()
    } else {
        body.to_vec()
    };

    Some(sd(Protocol::Sercosiii, t, rem))
}
