//! DL/T 645-2007 Smart Electricity Meter (`dlt645`) reverse decompiler.
//!
//! Standard: DL/T 645-2007 (Chinese National Standard, Multi-function Energy Meter Comm Protocol).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bytes_if;
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `dlt645` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dlt645(payload: &[u8]) -> Option<ProtocolDissection> {
    let pre = payload.iter().take_while(|&&b| b == 0xFE).count();
    let frame = payload.get(pre..)?;
    if frame.len() < 12 || frame[0] != 0x68 || frame[7] != 0x68 {
        return None;
    }
    let len = usize::from(frame[9]);
    let end_rel = 12usize.checked_add(len)?;
    if frame.get(end_rel - 1) != Some(&0x16) {
        return None;
    }
    let addr = frame.get(1..7)?;
    let ctrl = frame[8];
    let cs = frame[end_rel - 2];
    let expected_cs = crate::builders::l7::dlt645::dlt645_checksum(frame.get(..end_rel - 2)?);
    let data_enc = frame.get(10..10 + len)?;

    let mut t = String::from("dlt645");
    push_if(&mut t, "fepreamble", pre as u8, 4);
    push_bytes_if(
        &mut t,
        "meteraddr",
        addr,
        crate::builders::l7::dlt645::DEFAULT_ADDR,
    );
    push_if(&mut t, "ctrl", ctrl, 0x11);
    if data_enc.len() >= 4 {
        let dataid = u32::from_le_bytes([
            data_enc[0].wrapping_sub(0x33),
            data_enc[1].wrapping_sub(0x33),
            data_enc[2].wrapping_sub(0x33),
            data_enc[3].wrapping_sub(0x33),
        ]);
        push_if(&mut t, "dataid", dataid, 0);
        if data_enc.len() > 4 {
            let extra: Vec<u8> = data_enc[4..].iter().map(|b| b.wrapping_sub(0x33)).collect();
            push_bytes_if(&mut t, "data", &extra, &[]);
        }
    }
    if cs != expected_cs {
        push_if(&mut t, "checksum", cs, 0);
    }
    let total_end = pre + end_rel;
    Some(sd(
        Protocol::Dlt645,
        t,
        payload.get(total_end..).unwrap_or(&[]).to_vec(),
    ))
}
