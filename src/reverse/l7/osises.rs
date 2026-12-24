//! ISO 8327-1 / X.225 OSI Session (`osises`) reverse decompiler.
//!
//! Standard: ISO/IEC 8327-1 / ITU-T X.225.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, parse_tpkt_cotp_dt, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Standard ISO 8327-1 Session CN parameter bytes matching `DEFAULT_BODY`.
const SES_PARAMS: &[u8] = &[
    0x05, 0x06, 0x13, 0x01, 0x00, 0x16, 0x01, 0x02, 0x14, 0x02, 0x00, 0x02,
];

/// Reads an ISO 8327-1 Session LI length field at `off`, returning `(len, next_off)`.
fn read_ses_len(data: &[u8], off: usize) -> Option<(usize, usize)> {
    let b0 = *data.get(off)?;
    if b0 < 0xFF {
        Some((usize::from(b0), off.checked_add(1)?))
    } else {
        let l = usize::from(c_be_u16(data, off.checked_add(1)?)?);
        Some((l, off.checked_add(3)?))
    }
}

/// Attempts to dissect a `osises` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_osises(payload: &[u8]) -> Option<ProtocolDissection> {
    let inner = parse_tpkt_cotp_dt(payload)?;
    let total = usize::from(c_be_u16(payload, 2)?);
    let spdu = *inner.first()?;
    let (slen, off) = read_ses_len(inner, 1)?;
    let end = off.checked_add(slen)?;
    if end != inner.len() || inner.get(off..off.checked_add(SES_PARAMS.len())?) != Some(SES_PARAMS)
    {
        return None;
    }
    let apdu = inner.get(off + SES_PARAMS.len()..end)?;
    if apdu.first() == Some(&0xC1) {
        return None;
    }
    let mut tokens = String::from("osises");
    push_if(&mut tokens, "spdu", spdu, 13);
    push_bytes_if(&mut tokens, "apduhex", apdu, &[]);
    Some(ProtocolDissection {
        protocol: Protocol::Osises,
        tokens,
        residual_payload: payload.get(total..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
