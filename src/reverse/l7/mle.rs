//! Mesh Link Establishment (Thread / OpenThread) (`mle`) reverse decompiler.
//!
//! Standard: Thread Specification / draft-kelsey-intarea-mesh-link-establishment (UDP 19788 over 6LoWPAN/ZEP).

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::carriers::crc16_ieee802154;
use crate::reverse::carriers::{c_be_u16, c_le_u16, parse_zep_v2_data};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `mle` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mle(payload: &[u8]) -> Option<ProtocolDissection> {
    let (_ch, _dev, _seq, psdu) = parse_zep_v2_data(payload)?;
    let body_len = psdu.len().checked_sub(2)?;
    let (body, fcs) = psdu.split_at_checked(body_len)?;
    if body.len() < 60 || fcs != crc16_ieee802154(body).to_le_bytes() {
        return None;
    }
    if c_le_u16(body, 0)? != 0x8841
        || *body.get(9)? != 0x41
        || (*body.get(10)? >> 4) != 6
        || *body.get(16)? != 17
        || c_be_u16(body, 50)? != 19788
        || c_be_u16(body, 52)? != 19788
    {
        return None;
    }
    let sechdr = *body.get(58)?;
    let cmd = *body.get(59)?;
    let mut tokens = String::from("mle");
    push_if(&mut tokens, "cmd", cmd, 0);
    push_if(&mut tokens, "sechdr", sechdr, 0xFF);
    Some(ProtocolDissection {
        protocol: Protocol::Mle,
        tokens,
        residual_payload: payload
            .get(32usize.checked_add(psdu.len())?..)
            .unwrap_or(&[])
            .to_vec(),
        explicit_transport: None,
    })
}
