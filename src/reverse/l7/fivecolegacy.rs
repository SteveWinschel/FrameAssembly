//! FiveCo Legacy Register Access Protocol (`fivecolegacy`) reverse decompiler.
//!
//! Standard: FiveCo Legacy Register Access spec (UDP 7010 / TCP 8004,8010).

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l7::fivecolegacy::compute_checksum_bytes;
use crate::reverse::carriers::{c_be_u16, c_le_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, sd};

/// Attempts to dissect a `fivecolegacy` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_fivecolegacy(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let fct_u16 = c_be_u16(payload, 0)?;
    let regid_u16 = c_be_u16(payload, 2)?;
    let datalen = c_be_u16(payload, 4)?;
    if fct_u16 > 255 || regid_u16 > 255 {
        return None;
    }
    let body_end = 6usize.checked_add(usize::from(datalen))?;
    let csum_end = body_end.checked_add(2)?;
    let (data, csum_off, residual_off) = if csum_end <= payload.len() {
        (payload.get(6..body_end)?, body_end, csum_end)
    } else {
        let end = payload.len().checked_sub(2)?;
        (payload.get(6..end)?, end, payload.len())
    };
    let actual_csum = c_le_u16(payload, csum_off)?;
    let expected_csum = u16::from_le_bytes(compute_checksum_bytes(payload.get(..csum_off)?));
    let actual_data_len = u16::try_from(data.len()).ok()?;

    let mut out = String::from("fivecolegacy");
    push_if(&mut out, "fct", fct_u16, 1);
    push_if(&mut out, "regid", regid_u16, 0);
    if datalen != actual_data_len {
        push_if(&mut out, "datalen", datalen, actual_data_len);
    }
    push_bytes_if(&mut out, "data", data, &[]);
    if actual_csum != expected_csum {
        push_hex(
            &mut out,
            "checksum",
            u64::from(actual_csum),
            u64::from(expected_csum),
            4,
        );
    }
    Some(sd(
        Protocol::Fivecolegacy,
        out,
        payload.get(residual_off..).unwrap_or(&[]).to_vec(),
    ))
}
