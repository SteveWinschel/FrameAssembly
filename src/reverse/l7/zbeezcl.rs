//! ZigBee Cluster Library (ZCL) (`zbeezcl`) reverse decompiler.
//!
//! Standard: ZigBee ZCL Specification Rev 8.

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::carriers::crc16_ieee802154;
use crate::reverse::carriers::{c_le_u16, parse_zep_v2_data, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `zbeezcl` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_zbeezcl(payload: &[u8]) -> Option<ProtocolDissection> {
    let (_ch, _dev, _seq, psdu) = parse_zep_v2_data(payload)?;
    let body_len = psdu.len().checked_sub(2)?;
    let (body, fcs) = psdu.split_at_checked(body_len)?;
    if body.len() < 30 || fcs != crc16_ieee802154(body).to_le_bytes() {
        return None;
    }
    if c_le_u16(body, 0)? != 0x8841
        || c_le_u16(body, 9)? != 0x0008
        || *body.get(17)? != 0
        || *body.get(18)? != 1
        || *body.get(23)? != 1
        || *body.get(24)? != 1
    {
        return None;
    }
    let panid = c_le_u16(body, 3)?;
    let clusterid = c_le_u16(body, 19)?;
    let profileid = c_le_u16(body, 21)?;
    let zclfc = *body.get(25)?;
    let zclseq = *body.get(26)?;
    let zclcmd = *body.get(27)?;
    let attrid = c_le_u16(body, 28)?;
    let zcldata = body.get(30..)?;
    let mut tokens = String::from("zbeezcl");
    push_if(&mut tokens, "panid", panid, 0x1234);
    push_if(&mut tokens, "clusterid", clusterid, 6);
    push_if(&mut tokens, "profileid", profileid, 0x0104);
    push_if(&mut tokens, "zclfc", zclfc, 0);
    push_if(&mut tokens, "zclseq", zclseq, 1);
    push_if(&mut tokens, "zclcmd", zclcmd, 0);
    push_if(&mut tokens, "attrid", attrid, 0);
    push_bytes_if(&mut tokens, "zcldata", zcldata, &[]);
    Some(ProtocolDissection {
        protocol: Protocol::Zbeezcl,
        tokens,
        residual_payload: payload
            .get(32usize.checked_add(psdu.len())?..)
            .unwrap_or(&[])
            .to_vec(),
        explicit_transport: None,
    })
}
