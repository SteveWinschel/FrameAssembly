//! MS-MSRP Messenger Service RPC (`messenger`) reverse decompiler.
//!
//! Standard: MS Windows Messenger RPC.

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::builders::l7::messenger::{
    DEFAULT_BODY, DEFAULT_FLAGS1, DEFAULT_FLAGS2, DEFAULT_IF_UUID, DEFAULT_IF_VER, DEFAULT_OPNUM,
    DEFAULT_PTYPE, DEFAULT_SEQNUM,
};
use crate::reverse::carriers::{c_le_u16, parse_dcerpc_cl_v4, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Default `messenger` activity UUID string (`11111111-2222-3333-4444-555555555555`).
const DEFAULT_ACTID_STR: &str = "11111111-2222-3333-4444-555555555555";

/// Default `messenger` object UUID string (`00000000-0000-0000-0000-000000000000`).
const DEFAULT_OBJID_STR: &str = "00000000-0000-0000-0000-000000000000";

/// Formats a 16-byte Microsoft mixed-endian UUID slice into canonical dashed lowercase text.
fn format_uuid_le(bytes: &[u8]) -> Option<String> {
    let b: &[u8; 16] = bytes.get(..16)?.try_into().ok()?;
    let mut out = String::with_capacity(36);
    let _ = write!(
        out,
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[3],
        b[2],
        b[1],
        b[0],
        b[5],
        b[4],
        b[7],
        b[6],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    );
    Some(out)
}

/// Attempts to dissect a `messenger` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_messenger(payload: &[u8]) -> Option<ProtocolDissection> {
    let (ptype, if_uuid, if_ver, opnum, seqnum, body) = parse_dcerpc_cl_v4(payload)?;
    if if_uuid != DEFAULT_IF_UUID
        || if_ver != DEFAULT_IF_VER
        || payload.get(4..8) != Some([0x10, 0x00, 0x00, 0x00].as_slice())
        || payload.get(56..60) != Some([0x00, 0x00, 0x00, 0x00].as_slice())
        || payload.get(70..74) != Some([0xFF, 0xFF, 0xFF, 0xFF].as_slice())
        || payload.get(76..80) != Some([0x00, 0x00, 0x00, 0x00].as_slice())
    {
        return None;
    }
    let blen = usize::from(c_le_u16(payload, 74)?);
    let end = 80usize.checked_add(blen)?;
    if end > payload.len() {
        return None;
    }
    let flags1 = *payload.get(2)?;
    let flags2 = *payload.get(3)?;
    let obj_str = format_uuid_le(payload.get(8..24)?)?;
    let act_str = format_uuid_le(payload.get(40..56)?)?;
    let default_stub = DEFAULT_BODY.get(80..).unwrap_or(&[]);

    let mut tokens = String::from("messenger");
    push_if(&mut tokens, "opnum", opnum, DEFAULT_OPNUM);
    push_if(&mut tokens, "ptype", ptype, DEFAULT_PTYPE);
    push_if(&mut tokens, "flags1", flags1, DEFAULT_FLAGS1);
    push_if(&mut tokens, "flags2", flags2, DEFAULT_FLAGS2);
    push_str_if(&mut tokens, "actid", &act_str, DEFAULT_ACTID_STR);
    push_str_if(&mut tokens, "objid", &obj_str, DEFAULT_OBJID_STR);
    push_if(&mut tokens, "seqnum", seqnum, DEFAULT_SEQNUM);
    if body != default_stub {
        if body.is_empty() {
            tokens.push_str(" stubhex \"\"");
        } else {
            push_bytes_if(&mut tokens, "stubhex", body, default_stub);
        }
    }
    Some(ProtocolDissection {
        protocol: Protocol::Messenger,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}
