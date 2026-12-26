//! ADwin Communication Protocol (`adwin`) reverse decompiler.
//!
//! Standard: Jager ADwin Real-Time DAQ UDP Protocol (UDP 6543).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_le_u32;
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect an `adwin` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_adwin(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 32 {
        return None;
    }
    let pkttype = c_le_u32(payload, 0)?;
    let status = c_le_u32(payload, 4)?;
    let pktindex = c_le_u32(payload, 8)?;
    let val1 = c_le_u32(payload, 12)?;
    let val2 = c_le_u32(payload, 16)?;
    let val3 = c_le_u32(payload, 20)?;
    let blocksize = c_le_u32(payload, 24)?;
    let address = c_le_u32(payload, 28)?;

    let mut t = String::from("adwin");
    push_if(&mut t, "pkttype", pkttype, 0);
    push_if(&mut t, "status", status, 0);
    push_if(&mut t, "pktindex", pktindex, 0);
    push_if(&mut t, "val1", val1, 0);
    push_if(&mut t, "val2", val2, 0);
    push_if(&mut t, "val3", val3, 0);
    push_if(&mut t, "blocksize", blocksize, 0);
    push_if(&mut t, "address", address, 0);

    let mut end = 32usize;
    if let (Some(count), Some(fifono)) = (c_le_u32(payload, 32), c_le_u32(payload, 36))
        && (count != 0 || fifono != 0)
        && count <= 65_535
        && fifono <= 255
    {
        push_if(&mut t, "count", count, 0);
        push_if(&mut t, "fifono", fifono, 0);
        end = 40;
    }

    Some(sd(
        Protocol::Adwin,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
