//! ZigBee Device Profile (ZDP) (`zbeezdp`) reverse decompiler.
//!
//! Standard: ZigBee PRO R22 §2.4.

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::carriers::crc16_ieee802154;
use crate::builders::l7::zbeezdp::DEF_ZDPDATA;
use crate::reverse::carriers::{c_le_u16, parse_zep_v2_data, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `zbeezdp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_zbeezdp(payload: &[u8]) -> Option<ProtocolDissection> {
    let (_ch, _dev, _seq, psdu) = parse_zep_v2_data(payload)?;
    let body_len = psdu.len().checked_sub(2)?;
    let (body, fcs) = psdu.split_at_checked(body_len)?;
    if body.len() < 30 || fcs != crc16_ieee802154(body).to_le_bytes() {
        return None;
    }
    if c_le_u16(body, 0)? != 0x8841
        || c_le_u16(body, 9)? != 0x0008
        || *body.get(17)? != 0
        || *body.get(18)? != 0
        || c_le_u16(body, 21)? != 0
        || *body.get(23)? != 0
        || *body.get(24)? != 1
    {
        return None;
    }
    let panid = c_le_u16(body, 3)?;
    let clusterid = c_le_u16(body, 19)?;
    let zdpseq = *body.get(25)?;
    let nwkaddr = c_le_u16(body, 26)?;
    let profileid = c_le_u16(body, 28)?;
    let zdpdata = body.get(30..)?;
    let mut tokens = String::from("zbeezdp");
    push_if(&mut tokens, "panid", panid, 0x1234);
    push_if(&mut tokens, "clusterid", clusterid, 6);
    push_if(&mut tokens, "zdpseq", zdpseq, 1);
    push_if(&mut tokens, "nwkaddr", nwkaddr, 0);
    push_if(&mut tokens, "profileid", profileid, 0x0104);
    push_bytes_if(&mut tokens, "zdpdata", zdpdata, DEF_ZDPDATA);
    Some(ProtocolDissection {
        protocol: Protocol::Zbeezdp,
        tokens,
        residual_payload: payload
            .get(32usize.checked_add(psdu.len())?..)
            .unwrap_or(&[])
            .to_vec(),
        explicit_transport: None,
    })
}
