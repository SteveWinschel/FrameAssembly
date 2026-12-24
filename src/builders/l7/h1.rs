//! Siemens SINEC H1 Protocol (`h1`) wire payload builder.
//!
//! Standard: Siemens SINEC H1 (Fetch/Write over ISO-on-TCP RFC 1006).

use alloc::vec::Vec;

use crate::ast::H1Spec;
use crate::builders::WireContext;

/// Builds a `h1` wire payload (TPKT + COTP DT + SINEC H1 `S5` header) from `spec` and `payload_bytes`.
pub fn build_h1_payload(_ctx: &WireContext<'_>, spec: &H1Spec, payload_bytes: &[u8]) -> Vec<u8> {
    let opcode = spec.opcode.unwrap_or(3);
    let org = spec.org.unwrap_or(1);
    let dbnr = spec.dbnr.unwrap_or(1);
    let dwnr = spec.dwnr.unwrap_or(0);
    let dlen = spec.dlen.unwrap_or(2);
    let resvalue = spec.resvalue.unwrap_or(0);
    let tpduref = spec.tpduref.unwrap_or(0) & 0x7f;
    let eot = spec.eot.unwrap_or(true);
    let reqblocktype = spec.reqblocktype.unwrap_or(3);
    let h1data = spec.h1data.as_deref().unwrap_or(&[]);

    let is_resp = reqblocktype == 0x0f || resvalue != 0;
    let mut h1 = Vec::with_capacity(16 + h1data.len());
    h1.extend_from_slice(b"S5");
    h1.push(0); // placeholder for h1len
    h1.push(0x01); // Opcode Block type
    h1.push(0x03); // Opcode Block len
    h1.push(opcode);

    if is_resp {
        h1.push(0x0f);
        h1.push(0x03);
        h1.push(resvalue);
    } else {
        h1.push(reqblocktype);
        h1.push(0x08);
        h1.push(org);
        h1.push(dbnr);
        h1.extend_from_slice(&dwnr.to_be_bytes());
        h1.extend_from_slice(&dlen.to_be_bytes());
    }
    h1.push(0xff); // Empty Block type
    h1.push(0x02); // Empty Block len

    let auto_h1len = u8::try_from(h1.len()).unwrap_or(u8::MAX);
    h1[2] = spec.h1len.unwrap_or(auto_h1len);
    h1.extend_from_slice(h1data);

    let tpkt_len = u16::try_from(7 + h1.len()).unwrap_or(u16::MAX);
    let mut body = Vec::with_capacity(7 + h1.len() + payload_bytes.len());
    body.push(0x03);
    body.push(0x00);
    body.extend_from_slice(&tpkt_len.to_be_bytes());
    body.push(0x02);
    body.push(0xf0);
    body.push((u8::from(eot) << 7) | tpduref);
    body.extend_from_slice(&h1);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
