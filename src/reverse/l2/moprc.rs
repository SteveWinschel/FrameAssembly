//! DEC MOP Remote Console Service (0x6002) (`moprc`) reverse decompiler.
//!
//! Standard: DEC Maintenance Operations Protocol v4 (EtherType 0x6002).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `moprc` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_moprc(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::moprc::DEFAULT_BODY;
    if payload.len() < 4 {
        return None;
    }
    let moplen = c_le_u16(payload, 0)?;
    let mopfunc = *payload.get(2)?;
    let mopres = *payload.get(3)?;
    let data_end = usize::from(moplen).saturating_add(2).min(payload.len());
    let resid_start = data_end.max(4);
    let mopdata = if data_end > 4 {
        payload.get(4..data_end).unwrap_or(&[])
    } else {
        &[]
    };
    let mut tokens = String::from("moprc");
    push_if(&mut tokens, "moplen", moplen, 2);
    push_if(&mut tokens, "mopfunc", mopfunc, 5);
    push_if(&mut tokens, "mopres", mopres, 0);
    push_bytes_if(&mut tokens, "mopdata", mopdata, &[]);
    let resid = if payload.len() >= def.len()
        && payload.get(resid_start..def.len()) == def.get(resid_start..def.len())
    {
        payload.get(def.len()..).unwrap_or(&[]).to_vec()
    } else {
        Vec::new()
    };
    Some(ProtocolDissection {
        protocol: Protocol::Moprc,
        tokens,
        residual_payload: resid,
        explicit_transport: None,
    })
}
