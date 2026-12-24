//! X Window System Protocol (X11) (`x11`) wire payload builder.
//!
//! Standard: X Consortium X11 Core Protocol (TCP 6000..6063).

use alloc::vec::Vec;

use crate::ast::X11Spec;
use crate::builders::WireContext;

/// Default zero-modifier `x11` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x2b, 0x00, 0x01, 0x00];

/// Appends a `u16` in little- or big-endian byte order.
fn push_u16(out: &mut Vec<u8>, v: u16, be: bool) {
    if be {
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

/// Appends a `u32` in little- or big-endian byte order.
fn push_u32(out: &mut Vec<u8>, v: u32, be: bool) {
    if be {
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

/// Builds an `x11` wire payload from `spec` and `payload_bytes`.
pub fn build_x11_payload(
    _ctx: &WireContext<'_>,
    spec: &X11Spec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == X11Spec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let be = spec.bigendian;
    let opcode = spec.opcode.unwrap_or(
        if (spec.drawable.is_some() || spec.gcid.is_some())
            && spec.winid.is_none()
            && spec.parent.is_none()
        {
            62
        } else {
            43
        },
    );
    let datafield = spec.datafield.unwrap_or(0);

    let mut out = Vec::with_capacity(32 + payload_bytes.len());
    out.push(opcode);
    out.push(datafield);
    out.extend_from_slice(&[0, 0]);

    let has_geom = spec.winid.is_some()
        || spec.parent.is_some()
        || spec.xpos.is_some()
        || spec.ypos.is_some()
        || spec.width.is_some()
        || spec.height.is_some()
        || spec.drawable.is_some()
        || spec.gcid.is_some();

    if opcode == 16 || (spec.atomname.is_some() && !has_geom) {
        let atom = spec.atomname.unwrap_or("").as_bytes();
        push_u16(&mut out, atom.len() as u16, be);
        push_u16(&mut out, 0, be);
        out.extend_from_slice(atom);
        while out.len() % 4 != 0 {
            out.push(0);
        }
    } else if has_geom {
        if opcode == 62 {
            push_u32(&mut out, spec.drawable.unwrap_or(0), be);
            push_u32(&mut out, spec.gcid.unwrap_or(0), be);
        } else {
            push_u32(&mut out, spec.winid.unwrap_or(0), be);
            push_u32(&mut out, spec.parent.unwrap_or(0), be);
        }
        push_u16(&mut out, spec.xpos.unwrap_or(0) as u16, be);
        push_u16(&mut out, spec.ypos.unwrap_or(0) as u16, be);
        push_u16(&mut out, spec.width.unwrap_or(1), be);
        push_u16(&mut out, spec.height.unwrap_or(1), be);
    }

    if let Some(ref extra) = spec.bodyhex
        && !extra.is_empty()
    {
        out.extend_from_slice(extra);
        while out.len() % 4 != 0 {
            out.push(0);
        }
    }

    let reqwords = spec.reqwords.unwrap_or((out.len() / 4) as u16);
    let wb = if be {
        reqwords.to_be_bytes()
    } else {
        reqwords.to_le_bytes()
    };
    out[2] = wb[0];
    out[3] = wb[1];
    out.extend_from_slice(payload_bytes);
    out
}
