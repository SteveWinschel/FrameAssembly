//! SAP HANA SQL Command Network Protocol (`saphdb`) reverse decompiler.
//!
//! Standard: SAP HANA SQL Command Network Protocol Specification.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u16, c_le_u32, c_le_u64};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `saphdb` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_saphdb(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 60 {
        return None;
    }
    let sessionid = c_le_u64(payload, 0)?;
    let packetcount = c_le_u32(payload, 8)?;
    let varpartlen = c_le_u32(payload, 12)?;
    let varpartsize = c_le_u32(payload, 16)?;
    let numsegm = c_le_u16(payload, 20)?;
    let packetopts = *payload.get(22)?;
    let segmlen = c_le_u32(payload, 32)?;
    let segmofs = c_le_u32(payload, 36)?;
    let numparts = c_le_u16(payload, 40)?;
    let segmnum = c_le_u16(payload, 42)?;
    let segmkind = *payload.get(44)?;
    let msgtype = *payload.get(45)?;
    let commit = *payload.get(46)?;
    if payload.get(47..60)?.iter().any(|&b| b != 0) {
        return None;
    }

    let mut tokens = String::from("saphdb");
    push_if(&mut tokens, "sessionid", sessionid, 1);
    push_if(&mut tokens, "packetcount", packetcount, 1);
    push_if(&mut tokens, "varpartlen", varpartlen, 24);
    push_if(&mut tokens, "varpartsize", varpartsize, 24);
    push_if(&mut tokens, "numsegm", numsegm, 1);
    push_if(&mut tokens, "packetopts", packetopts, 0);
    push_if(&mut tokens, "segmlen", segmlen, 24);
    push_if(&mut tokens, "segmofs", segmofs, 0);
    push_if(&mut tokens, "numparts", numparts, 1);
    push_if(&mut tokens, "segmnum", segmnum, 1);
    push_if(&mut tokens, "segmkind", segmkind, 0);
    push_if(&mut tokens, "msgtype", msgtype, 0);
    push_if(&mut tokens, "commit", commit, 0);

    Some(ProtocolDissection {
        protocol: Protocol::Saphdb,
        tokens,
        residual_payload: payload.get(60..)?.to_vec(),
        explicit_transport: None,
    })
}
