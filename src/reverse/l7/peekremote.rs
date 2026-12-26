//! OmniPeek / AiroPeek Remote 802.11 Capture (`peekremote`) reverse decompiler.
//!
//! Standard: WildPackets/Savvius OmniPeek PeekRemote protocol (Wireshark packet-peekremote.c).

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l7::peekremote::DEFAULT_DATA;
use crate::reverse::carriers::{c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `peekremote` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_peekremote(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 20
        || payload.get(2..8)? != [0u8; 6]
        || *payload.get(17)? != 0
        || *payload.get(19)? != 0
    {
        return None;
    }
    let signaldbm = *payload.first()? as i8;
    let noisedbm = *payload.get(1)? as i8;
    let packetlen = c_be_u32(payload, 8)?;
    let slicelen = c_be_u32(payload, 12)?;
    let slice_usize = usize::try_from(slicelen).ok()?;
    let end = 20usize.checked_add(slice_usize)?;
    let data = payload.get(20..end)?;
    let flags = *payload.get(16)?;
    let channel = *payload.get(18)?;
    let mut t = String::from("peekremote");
    push_if(&mut t, "signaldbm", signaldbm, 0);
    push_if(&mut t, "noisedbm", noisedbm, 0);
    push_if(&mut t, "packetlen", packetlen, slicelen);
    push_if(&mut t, "flags", flags, 0);
    push_if(&mut t, "channel", channel, 0);
    push_bytes_if(&mut t, "data", data, DEFAULT_DATA);
    Some(sd(Protocol::Peekremote, t, payload.get(end..)?.to_vec()))
}
