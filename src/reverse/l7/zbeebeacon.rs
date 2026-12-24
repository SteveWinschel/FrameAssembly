//! ZigBee Beacon Frame (`zbeebeacon`) reverse decompiler.
//!
//! Standard: ZigBee PRO R22 §3.6.7.

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::carriers::crc16_ieee802154;
use crate::reverse::carriers::{c_le_u16, parse_zep_v2_data, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Default 64-bit Extended PAN ID (`0000000000000000`).
const DEF_EPID: [u8; 8] = [0u8; 8];

/// Attempts to dissect a `zbeebeacon` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_zbeebeacon(payload: &[u8]) -> Option<ProtocolDissection> {
    let (_ch, _dev, _seq, psdu) = parse_zep_v2_data(payload)?;
    let body_len = psdu.len().checked_sub(2)?;
    let (body, fcs) = psdu.split_at_checked(body_len)?;
    if body.len() != 26
        || fcs != crc16_ieee802154(body).to_le_bytes()
        || c_le_u16(body, 0)? != 0x8000
        || *body.get(11)? != 0x00
    {
        return None;
    }
    let panid = c_le_u16(body, 3)?;
    let srcshort = c_le_u16(body, 5)?;
    let superframe = c_le_u16(body, 7)?;
    let stackprof = *body.get(12)? & 0x0F;
    let epid = body.get(14..22)?;
    let mut tokens = String::from("zbeebeacon");
    push_if(&mut tokens, "panid", panid, 0x1234);
    push_if(&mut tokens, "srcshort", srcshort, 0);
    push_if(&mut tokens, "superframe", superframe, 0xCFFF);
    push_if(&mut tokens, "stackprof", stackprof, 2);
    push_bytes_if(&mut tokens, "epid", epid, &DEF_EPID);
    Some(ProtocolDissection {
        protocol: Protocol::Zbeebeacon,
        tokens,
        residual_payload: payload
            .get(32usize.checked_add(psdu.len())?..)
            .unwrap_or(&[])
            .to_vec(),
        explicit_transport: None,
    })
}
