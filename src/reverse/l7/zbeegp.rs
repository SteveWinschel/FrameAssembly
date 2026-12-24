//! ZigBee Green Power (ZGP) (`zbeegp`) reverse decompiler.
//!
//! Standard: ZigBee Green Power Spec 1.1.2.

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::carriers::crc16_ieee802154;
use crate::reverse::carriers::{c_le_u16, c_le_u32, parse_zep_v2_data, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `zbeegp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_zbeegp(payload: &[u8]) -> Option<ProtocolDissection> {
    let (_ch, _dev, _seq, psdu) = parse_zep_v2_data(payload)?;
    let body_len = psdu.len().checked_sub(2)?;
    let (body, fcs) = psdu.split_at_checked(body_len)?;
    if body.len() < 13
        || fcs != crc16_ieee802154(body).to_le_bytes()
        || c_le_u16(body, 0)? != 0x0801
        || c_le_u16(body, 3)? != 0xFFFF
        || c_le_u16(body, 5)? != 0xFFFF
    {
        return None;
    }
    let gpfcf = *body.get(7)?;
    let srcid = c_le_u32(body, 8)?;
    let gpcmd = *body.get(12)?;
    let gpdata = body.get(13..)?;
    let mut tokens = String::from("zbeegp");
    push_if(&mut tokens, "gpfcf", gpfcf, 0x0C);
    push_if(&mut tokens, "srcid", srcid, 0x1234_5678);
    push_if(&mut tokens, "gpcmd", gpcmd, 0x20);
    push_bytes_if(&mut tokens, "gpdata", gpdata, &[]);
    Some(ProtocolDissection {
        protocol: Protocol::Zbeegp,
        tokens,
        residual_payload: payload
            .get(32usize.checked_add(psdu.len())?..)
            .unwrap_or(&[])
            .to_vec(),
        explicit_transport: None,
    })
}
