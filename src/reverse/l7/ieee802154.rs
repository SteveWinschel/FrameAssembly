//! IEEE 802.15.4 MAC over ZEPv2 (`ieee802154`) reverse decompiler.
//!
//! Standard: IEEE 802.15.4-2020.

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::carriers::crc16_ieee802154;
use crate::builders::l7::ieee802154::DEF_MACDATA;
use crate::reverse::carriers::{c_le_u16, parse_zep_v2_data, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `ieee802154` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ieee802154(payload: &[u8]) -> Option<ProtocolDissection> {
    let (channel, _dev, _seq, psdu) = parse_zep_v2_data(payload)?;
    let lqi = *payload.get(8)?;
    let body_len = psdu.len().checked_sub(2)?;
    let (body, fcs) = psdu.split_at_checked(body_len)?;
    if body.len() < 9 || fcs != crc16_ieee802154(body).to_le_bytes() {
        return None;
    }
    let fcf = c_le_u16(body, 0)?;
    let macseq = *body.get(2)?;
    let panid = c_le_u16(body, 3)?;
    let dstshort = c_le_u16(body, 5)?;
    let srcshort = c_le_u16(body, 7)?;
    let macdata = body.get(9..)?;
    if macdata.is_empty()
        && super::zep::dissect_zep(crate::ast::TransportProto::Udp, 17754, 17754, payload).is_some()
    {
        return None;
    }
    let mut tokens = String::from("ieee802154");
    push_if(&mut tokens, "channel", channel, 11);
    push_if(&mut tokens, "lqi", lqi, 200);
    push_if(&mut tokens, "panid", panid, 0x1234);
    push_if(&mut tokens, "dstshort", dstshort, 0);
    push_if(&mut tokens, "srcshort", srcshort, 1);
    push_if(&mut tokens, "fcf", fcf, 0x8841);
    push_if(&mut tokens, "macseq", macseq, 1);
    push_bytes_if(&mut tokens, "macdata", macdata, DEF_MACDATA);
    Some(ProtocolDissection {
        protocol: Protocol::Ieee802154,
        tokens,
        residual_payload: payload
            .get(32usize.checked_add(psdu.len())?..)
            .unwrap_or(&[])
            .to_vec(),
        explicit_transport: None,
    })
}
