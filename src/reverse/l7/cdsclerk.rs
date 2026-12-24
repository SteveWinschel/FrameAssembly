//! DCE CDS Clerk Server Calls (`cdsclerk`) reverse decompiler.
//!
//! Standard: OSF DCE 1.1 Directory Services (cds_clerkserver.idl).

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l7::cdsclerk::{
    DEFAULT_ACTID, DEFAULT_BODY, DEFAULT_FLAGS1, DEFAULT_FLAGS2, DEFAULT_IF_UUID, DEFAULT_IF_VER,
    DEFAULT_OBJID, DEFAULT_OPNUM, DEFAULT_PTYPE, DEFAULT_SEQNUM,
};
use crate::reverse::carriers::{c_le_u16, parse_dcerpc_cl_v4};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `cdsclerk` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_cdsclerk(payload: &[u8]) -> Option<ProtocolDissection> {
    let (ptype, if_uuid, if_ver, opnum, seqnum, body) = parse_dcerpc_cl_v4(payload)?;
    if if_uuid != DEFAULT_IF_UUID
        || if_ver != DEFAULT_IF_VER
        || ptype != DEFAULT_PTYPE
        || payload.get(2..8)
            != Some([DEFAULT_FLAGS1, DEFAULT_FLAGS2, 0x10, 0x00, 0x00, 0x00].as_slice())
        || payload.get(8..24) != Some(DEFAULT_OBJID.as_slice())
        || payload.get(40..56) != Some(DEFAULT_ACTID.as_slice())
        || payload.get(56..60) != Some([0x00, 0x00, 0x00, 0x00].as_slice())
        || seqnum != DEFAULT_SEQNUM
        || payload.get(70..74) != Some([0xFF, 0xFF, 0xFF, 0xFF].as_slice())
        || payload.get(76..80) != Some([0x00, 0x00, 0x00, 0x00].as_slice())
    {
        return None;
    }
    let blen = usize::from(c_le_u16(payload, 74)?);
    let end = 80usize.checked_add(blen)?;
    let default_stub = DEFAULT_BODY.get(80..).unwrap_or(&[]);
    if end > payload.len() || body != default_stub {
        return None;
    }
    let mut tokens = String::from("cdsclerk");
    push_if(&mut tokens, "opnum", opnum, DEFAULT_OPNUM);
    Some(ProtocolDissection {
        protocol: Protocol::Cdsclerk,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}
