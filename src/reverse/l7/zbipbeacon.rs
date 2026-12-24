//! ZigBee IP Beacon (`zbipbeacon`) reverse decompiler.
//!
//! Standard: ZigBee IP / IEEE 802.15.4 Beacon (protocol ID 0x02).

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::carriers::crc16_ieee802154;
use crate::reverse::carriers::{c_le_u16, parse_zep_v2_data};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `zbipbeacon` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_zbipbeacon(payload: &[u8]) -> Option<ProtocolDissection> {
    let (_ch, _dev, _seq, psdu) = parse_zep_v2_data(payload)?;
    let body_len = psdu.len().checked_sub(2)?;
    let (body, fcs) = psdu.split_at_checked(body_len)?;
    if body.len() != 30
        || fcs != crc16_ieee802154(body).to_le_bytes()
        || c_le_u16(body, 0)? != 0x8000
        || c_le_u16(body, 5)? != 0x0001
        || c_le_u16(body, 7)? != 0xFFFF
    {
        return None;
    }
    let protoid = *body.get(11)?;
    let mut tokens = String::from("zbipbeacon");
    push_if(&mut tokens, "protoid", protoid, 2);
    Some(ProtocolDissection {
        protocol: Protocol::Zbipbeacon,
        tokens,
        residual_payload: payload
            .get(32usize.checked_add(psdu.len())?..)
            .unwrap_or(&[])
            .to_vec(),
        explicit_transport: None,
    })
}
