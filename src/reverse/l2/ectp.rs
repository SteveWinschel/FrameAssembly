//! Ethernet Configuration Testing Protocol (LOOP/ECTP) (`ectp`) reverse decompiler.
//!
//! Standard: DIX Ethernet v2.0 Section 8 (CTP).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_le_u16, push_bytes_if};
use crate::reverse::{push_if, push_mac_if};
use alloc::string::String;

/// Attempts to dissect a `ectp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ectp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 6 {
        return None;
    }
    let skipcount = c_le_u16(payload, 0)?;
    let function = c_le_u16(payload, 2)?;
    let mut tokens = String::from("ectp");
    push_if(&mut tokens, "skipcount", skipcount, 0);
    push_if(&mut tokens, "function", function, 2);
    let mut pos = 6usize;
    if function == 2 && payload.len() >= 14 {
        let f1 = payload.get(4..10)?;
        let fwdaddr = [f1[0], f1[1], f1[2], f1[3], f1[4], f1[5]];
        push_mac_if(
            &mut tokens,
            "fwdaddr",
            fwdaddr,
            [0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB],
        );
        pos = 10usize;
        if c_le_u16(payload, pos) == Some(2) && payload.len() >= pos + 12 {
            let f2 = payload.get(pos + 2..pos + 8)?;
            let fwdaddr2 = [f2[0], f2[1], f2[2], f2[3], f2[4], f2[5]];
            push_mac_if(&mut tokens, "fwdaddr2", fwdaddr2, [0; 6]);
            pos += 8;
        }
        let func2 = c_le_u16(payload, pos)?;
        let receipt = c_le_u16(payload, pos + 2)?;
        push_if(&mut tokens, "func2", func2, 1);
        push_if(&mut tokens, "receipt", receipt, 1);
        pos += 4;
    } else if function == 1 {
        let receipt = c_le_u16(payload, 4)?;
        push_if(&mut tokens, "receipt", receipt, 1);
    }
    let consumed = 46usize.min(payload.len());
    if let Some(pat_area) = payload.get(pos..consumed) {
        let end = pat_area.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
        if end > 0
            && let Some(pat) = pat_area.get(..end)
        {
            if pat.len() >= 2 && pat.iter().all(|&b| b == 0xAA) {
                push_if(&mut tokens, "patlen", pat.len() as u16, 0);
            } else {
                push_bytes_if(&mut tokens, "pattern", pat, &[]);
            }
        }
    }
    Some(ProtocolDissection {
        protocol: Protocol::Ectp,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
