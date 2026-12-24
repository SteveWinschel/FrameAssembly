//! CORBA GIOP (`giop`) Layer 7 wire payload builder.
//!
//! Standard: OMG CORBA 3.x General Inter-ORB Protocol (IIOP TCP 2809).

use alloc::vec::Vec;

use crate::ast::GiopSpec;
use crate::builders::WireContext;

/// Appends a `u32` encoded according to `le`.
fn push_u32(out: &mut Vec<u8>, v: u32, le: bool) {
    if le {
        out.extend_from_slice(&v.to_le_bytes());
    } else {
        out.extend_from_slice(&v.to_be_bytes());
    }
}

/// Builds a `giop` wire payload from `spec` and `payload_bytes`.
pub fn build_giop_payload(
    _ctx: &WireContext<'_>,
    spec: &GiopSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let majorver = spec.majorver.unwrap_or(1);
    let minorver = spec.minorver.unwrap_or(2);
    let le = spec.littleendian.unwrap_or(false);
    let frag = spec.fragment.unwrap_or(false);
    let ziop = spec.ziop.unwrap_or(false);
    let flags = u8::from(le) | (u8::from(frag) << 1) | (u8::from(ziop) << 2);
    let msgtype = spec.msgtype.unwrap_or(5);
    let reqid = spec.reqid.unwrap_or(1);
    let op = spec.operation.unwrap_or("");
    let objkey = spec.objkey.as_deref().unwrap_or(&[]);
    let replystatus = spec.replystatus.unwrap_or(0);

    let mut body = Vec::new();
    match msgtype {
        0 => {
            // GIOP 1.2 Request header: reqid, response_flags, reserved[3], TargetAddress(KeyAddr), op.
            push_u32(&mut body, reqid, le);
            body.extend_from_slice(&[0x03, 0x00, 0x00, 0x00]);
            let disc: u16 = 0; // KeyAddr
            if le {
                body.extend_from_slice(&disc.to_le_bytes());
            } else {
                body.extend_from_slice(&disc.to_be_bytes());
            }
            body.extend_from_slice(&[0x00, 0x00]);
            push_u32(&mut body, u32::try_from(objkey.len()).unwrap_or(0), le);
            body.extend_from_slice(objkey);
            while body.len() % 4 != 0 {
                body.push(0x00);
            }
            let op_bytes = op.as_bytes();
            let op_len = u32::try_from(op_bytes.len().saturating_add(1)).unwrap_or(1);
            push_u32(&mut body, op_len, le);
            body.extend_from_slice(op_bytes);
            body.push(0x00);
        }
        1 => {
            // GIOP 1.2 Reply header: reqid, reply_status, service_context_list count (0).
            push_u32(&mut body, reqid, le);
            push_u32(&mut body, replystatus, le);
            push_u32(&mut body, 0, le);
        }
        3 => {
            // GIOP 1.2 LocateRequest header: reqid, TargetAddress(KeyAddr).
            push_u32(&mut body, reqid, le);
            body.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
            push_u32(&mut body, u32::try_from(objkey.len()).unwrap_or(0), le);
            body.extend_from_slice(objkey);
        }
        _ => {}
    }

    let mut out = Vec::with_capacity(12 + body.len() + payload_bytes.len());
    out.extend_from_slice(b"GIOP");
    out.push(majorver);
    out.push(minorver);
    out.push(flags);
    out.push(msgtype);
    push_u32(&mut out, u32::try_from(body.len()).unwrap_or(0), le);
    out.extend_from_slice(&body);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
