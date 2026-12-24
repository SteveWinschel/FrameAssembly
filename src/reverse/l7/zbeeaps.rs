//! ZigBee Application Support Layer (APS) (`zbeeaps`) reverse decompiler.
//!
//! Standard: ZigBee PRO R22 §2.2.5.

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::carriers::crc16_ieee802154;
use crate::reverse::carriers::{c_le_u16, parse_zep_v2_data};
use crate::reverse::{ProtocolDissection, push_if};

/// Default `zbeenwk` payload signature avoided so `zbeenwk` is never shadowed.
const NWK_DEFAULT_DATA: &[u8] = &[0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];

/// Attempts to dissect a `zbeeaps` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_zbeeaps(payload: &[u8]) -> Option<ProtocolDissection> {
    let (_ch, _dev, _seq, psdu) = parse_zep_v2_data(payload)?;
    let body_len = psdu.len().checked_sub(2)?;
    let (body, fcs) = psdu.split_at_checked(body_len)?;
    if body.len() != 25 || fcs != crc16_ieee802154(body).to_le_bytes() {
        return None;
    }
    if c_le_u16(body, 0)? != 0x8841
        || c_le_u16(body, 5)? != 0
        || c_le_u16(body, 7)? != 1
        || c_le_u16(body, 9)? != 0x0008
        || body.get(17..25) == Some(NWK_DEFAULT_DATA)
    {
        return None;
    }
    let panid = c_le_u16(body, 3)?;
    let nwkdst = c_le_u16(body, 11)?;
    let nwksrc = c_le_u16(body, 13)?;
    let apsfcf = *body.get(17)?;
    let dstep = *body.get(18)?;
    let clusterid = c_le_u16(body, 19)?;
    let profileid = c_le_u16(body, 21)?;
    let srcep = *body.get(23)?;
    let apscnt = *body.get(24)?;
    if profileid != 0x0104 && !(dstep == 1 && srcep == 1) {
        return None;
    }
    let mut tokens = String::from("zbeeaps");
    push_if(&mut tokens, "panid", panid, 0x1234);
    push_if(&mut tokens, "nwkdst", nwkdst, 0);
    push_if(&mut tokens, "nwksrc", nwksrc, 0x1234);
    push_if(&mut tokens, "apsfcf", apsfcf, 0);
    push_if(&mut tokens, "dstep", dstep, 1);
    push_if(&mut tokens, "clusterid", clusterid, 0);
    push_if(&mut tokens, "profileid", profileid, 0x0104);
    push_if(&mut tokens, "srcep", srcep, 1);
    push_if(&mut tokens, "apscnt", apscnt, 1);
    Some(ProtocolDissection {
        protocol: Protocol::Zbeeaps,
        tokens,
        residual_payload: payload
            .get(32usize.checked_add(psdu.len())?..)
            .unwrap_or(&[])
            .to_vec(),
        explicit_transport: None,
    })
}
