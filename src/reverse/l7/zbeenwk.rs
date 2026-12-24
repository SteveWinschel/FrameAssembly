//! ZigBee Network Layer (NWK) over ZEPv2 (`zbeenwk`) reverse decompiler.
//!
//! Standard: ZigBee PRO R22 §3.3.

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::carriers::crc16_ieee802154;
use crate::builders::l7::zbeenwk::DEF_NWKDATA;
use crate::reverse::carriers::{c_le_u16, parse_zep_v2_data, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `zbeenwk` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_zbeenwk(payload: &[u8]) -> Option<ProtocolDissection> {
    let (channel, _dev, _seq, psdu) = parse_zep_v2_data(payload)?;
    let body_len = psdu.len().checked_sub(2)?;
    let (body, fcs) = psdu.split_at_checked(body_len)?;
    if body.len() < 17
        || fcs != crc16_ieee802154(body).to_le_bytes()
        || c_le_u16(body, 0)? != 0x8841
        || c_le_u16(body, 5)? != 0
        || c_le_u16(body, 7)? != 1
    {
        return None;
    }
    let panid = c_le_u16(body, 3)?;
    let nwkfcf = c_le_u16(body, 9)?;
    let nwkdst = c_le_u16(body, 11)?;
    let nwksrc = c_le_u16(body, 13)?;
    let radius = *body.get(15)?;
    let nwkseq = *body.get(16)?;
    if nwkfcf != 0x0008 && !(nwksrc == 0x1234 && radius == 10) {
        return None;
    }
    let nwkdata = body.get(17..)?;
    let mut tokens = String::from("zbeenwk");
    push_if(&mut tokens, "channel", channel, 11);
    push_if(&mut tokens, "panid", panid, 0x1234);
    push_if(&mut tokens, "nwkfcf", nwkfcf, 0x0008);
    push_if(&mut tokens, "nwkdst", nwkdst, 0);
    push_if(&mut tokens, "nwksrc", nwksrc, 0x1234);
    push_if(&mut tokens, "radius", radius, 10);
    push_if(&mut tokens, "nwkseq", nwkseq, 1);
    push_bytes_if(&mut tokens, "nwkdata", nwkdata, DEF_NWKDATA);
    Some(ProtocolDissection {
        protocol: Protocol::Zbeenwk,
        tokens,
        residual_payload: payload
            .get(32usize.checked_add(psdu.len())?..)
            .unwrap_or(&[])
            .to_vec(),
        explicit_transport: None,
    })
}
