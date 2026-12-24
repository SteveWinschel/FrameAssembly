//! Art-Net (DMX512 over UDP) (`artnet`) wire payload builder.
//!
//! Standard: Artistic Licence Art-Net 4 (UDP `6454`).

use crate::ast::ArtnetSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Default DMX512 channel levels (`ff804000`).
const DEFAULT_DMX: &[u8] = &[0xFF, 0x80, 0x40, 0x00];

/// Parses an Art-Net opcode keyword or numeric `u16`.
fn parse_opcode(val: &str) -> u16 {
    match val {
        "artpoll" => 0x2000,
        "artpollreply" => 0x2100,
        "artdiagdata" => 0x2300,
        "artdmx" => 0x5000,
        "artnzs" => 0x5100,
        "artsync" => 0x5200,
        "artaddress" => 0x6000,
        other => other.parse::<u16>().unwrap_or(0x5000),
    }
}

/// Builds an `artnet` wire payload from `spec` and `payload_bytes`.
pub fn build_artnet_payload(
    _ctx: &WireContext<'_>,
    spec: &ArtnetSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let opcode = spec.opcode.map_or(0x5000, parse_opcode);
    let version = spec.version.unwrap_or(14);
    let mut out = Vec::with_capacity(64 + payload_bytes.len());
    out.extend_from_slice(b"Art-Net\0");
    out.extend_from_slice(&opcode.to_le_bytes());

    match opcode {
        0x2000 => {
            out.extend_from_slice(&version.to_be_bytes());
            out.push(spec.talktome.unwrap_or(0));
            out.push(spec.priority.unwrap_or(0));
        }
        0x2100 => {
            let mut body = alloc::vec![0u8; 229];
            if let Some(sn) = spec.shortname {
                let b = sn.as_bytes();
                let n = b.len().min(17);
                body[16..16 + n].copy_from_slice(&b[..n]);
            }
            if let Some(ln) = spec.longname {
                let b = ln.as_bytes();
                let n = b.len().min(63);
                body[34..34 + n].copy_from_slice(&b[..n]);
            }
            out.extend_from_slice(&body);
        }
        0x5200 => {
            out.extend_from_slice(&version.to_be_bytes());
            out.extend_from_slice(&[0x00, 0x00]);
        }
        _ => {
            out.extend_from_slice(&version.to_be_bytes());
            out.push(spec.seqno.unwrap_or(1));
            out.push(spec.physical.unwrap_or(0));
            let subuni =
                ((spec.subnet.unwrap_or(0) & 0x0F) << 4) | (spec.universe.unwrap_or(0) & 0x0F);
            out.push(subuni);
            out.push(spec.net.unwrap_or(0) & 0x7F);
            let mut dmx: Vec<u8> = if let Some(d) = spec.dmx.as_deref() {
                d.to_vec()
            } else {
                let want = usize::from(spec.channels.unwrap_or(4).clamp(2, 512));
                if want == 4 {
                    DEFAULT_DMX.to_vec()
                } else {
                    alloc::vec![0u8; want]
                }
            };
            if let Some(ch) = spec.channels {
                let want = usize::from(ch.clamp(2, 512));
                if dmx.len() < want {
                    dmx.resize(want, 0);
                }
            }
            out.extend_from_slice(&(dmx.len().min(512) as u16).to_be_bytes());
            out.extend_from_slice(&dmx[..dmx.len().min(512)]);
        }
    }
    out.extend_from_slice(payload_bytes);
    out
}
