//! HyperSCSI (SCSI over Ethernet) (`hyperscsi`) reverse decompiler.
//!
//! Standard: HyperSCSI Protocol Spec (IEEE EtherType 0x889A).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, push_bool_if};
use crate::reverse::push_if;
use alloc::string::String;

/// Attempts to dissect a `hyperscsi` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_hyperscsi(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 10 {
        return None;
    }
    let b0 = *payload.first()?;
    let ver = (b0 >> 4) & 0x0F;
    let lastfrag = (b0 & 0x08) != 0;
    let cmd = *payload.get(1)?;
    let tag = c_be_u16(payload, 2)?;
    let fragno = *payload.get(4)?;
    let devid = *payload.get(5)?;
    let lun = *payload.get(6)?;
    let status = *payload.get(7)?;
    let paylen = c_be_u16(payload, 8)?;
    let mut tokens = String::from("hyperscsi");
    push_if(&mut tokens, "version", ver, 1);
    push_bool_if(&mut tokens, "lastfrag", lastfrag, false);
    push_if(&mut tokens, "cmd", cmd, 0);
    push_if(&mut tokens, "tag", tag, 1);
    push_if(&mut tokens, "fragno", fragno, 0);
    push_if(&mut tokens, "devid", devid, 0);
    push_if(&mut tokens, "lun", lun, 0);
    push_if(&mut tokens, "status", status, 0);
    push_if(&mut tokens, "paylen", paylen, 0);
    if payload.len() < 46 {
        push_if(
            &mut tokens,
            "padlen",
            payload.len().saturating_sub(8) as u8,
            38,
        );
    }
    let consumed = 46usize.min(payload.len());
    Some(ProtocolDissection {
        protocol: Protocol::Hyperscsi,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
