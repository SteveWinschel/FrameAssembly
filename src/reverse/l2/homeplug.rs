//! HomePlug 1.0 Powerline MAC Management (`homeplug`) reverse decompiler.
//!
//! Standard: HomePlug 1.0 Specification.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::push_bool_if;
use crate::reverse::push_if;
use alloc::string::String;

/// Attempts to dissect a `homeplug` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_homeplug(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let mctrl = *payload.first()?;
    let mctrlres = (mctrl >> 4) & 0x0F;
    let nummme = mctrl & 0x0F;
    let mehdr = *payload.get(1)?;
    let mev = (mehdr >> 5) & 0x07;
    let mmtype = mehdr & 0x1F;
    let mel = *payload.get(2)?;
    let tone = *payload.get(3)?;
    let txrate = payload.get(4).copied().unwrap_or(0);
    let rxrate = payload.get(5).copied().unwrap_or(0);
    let netflag = payload.get(6).copied().unwrap_or(0) != 0;
    let keytype = payload.get(7).copied().unwrap_or(0);
    let mut tokens = String::from("homeplug");
    push_if(&mut tokens, "nummme", nummme, 1);
    push_if(&mut tokens, "mctrlres", mctrlres, 0);
    push_if(&mut tokens, "mev", mev, 0);
    push_if(&mut tokens, "mmtype", mmtype, 0);
    push_if(&mut tokens, "mel", mel, 1);
    push_if(&mut tokens, "tone", tone, 0);
    push_if(&mut tokens, "txrate", txrate, 0);
    push_if(&mut tokens, "rxrate", rxrate, 0);
    push_bool_if(&mut tokens, "netflag", netflag, false);
    push_if(&mut tokens, "keytype", keytype, 0);
    if payload.len() < 46 {
        push_if(
            &mut tokens,
            "padlen",
            payload.len().saturating_sub(4) as u8,
            42,
        );
    }
    let consumed = 46usize.min(payload.len());
    Some(ProtocolDissection {
        protocol: Protocol::Homeplug,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
