//! Synergy / Barrier KVM Sharing Protocol (`synergy`) wire payload builder.
//!
//! Standard: Synergy / Barrier TCP Protocol (TCP 24800).

use alloc::vec::Vec;

use crate::ast::SynergySpec;
use crate::builders::WireContext;

/// Default zero-modifier `synergy` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x0b, 0x53, 0x79, 0x6e, 0x65, 0x72, 0x67, 0x79, 0x00, 0x01, 0x00, 0x06,
];

/// Builds a `synergy` wire payload from `spec` and `payload_bytes`.
pub fn build_synergy_payload(
    _ctx: &WireContext<'_>,
    spec: &SynergySpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SynergySpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let cmd = spec.cmd.unwrap_or("hello");
    let mut body = Vec::new();
    match cmd {
        "noop" => body.extend_from_slice(b"CNOP"),
        "calv" => body.extend_from_slice(b"CALV"),
        "cbye" => body.extend_from_slice(b"CBYE"),
        "cout" => body.extend_from_slice(b"COUT"),
        "qinf" => body.extend_from_slice(b"QINF"),
        "cinn" => {
            body.extend_from_slice(b"CINN");
            body.extend_from_slice(&spec.xpos.unwrap_or(0).to_be_bytes());
            body.extend_from_slice(&spec.ypos.unwrap_or(0).to_be_bytes());
            body.extend_from_slice(&0u32.to_be_bytes());
            body.extend_from_slice(&spec.keymask.unwrap_or(0).to_be_bytes());
        }
        "dkdn" => {
            body.extend_from_slice(b"DKDN");
            body.extend_from_slice(&spec.keyid.unwrap_or(0).to_be_bytes());
            body.extend_from_slice(&spec.keymask.unwrap_or(0).to_be_bytes());
        }
        "dkup" => {
            body.extend_from_slice(b"DKUP");
            body.extend_from_slice(&spec.keyid.unwrap_or(0).to_be_bytes());
            body.extend_from_slice(&spec.keymask.unwrap_or(0).to_be_bytes());
        }
        "dmmv" => {
            body.extend_from_slice(b"DMMV");
            body.extend_from_slice(&spec.xpos.unwrap_or(0).to_be_bytes());
            body.extend_from_slice(&spec.ypos.unwrap_or(0).to_be_bytes());
        }
        "dmdn" => {
            body.extend_from_slice(b"DMDN");
            body.push(spec.button.unwrap_or(1));
        }
        "dmup" => {
            body.extend_from_slice(b"DMUP");
            body.push(spec.button.unwrap_or(1));
        }
        "cclp" => {
            body.extend_from_slice(b"CCLP");
            body.push(0);
            body.extend_from_slice(&0u32.to_be_bytes());
        }
        "dclp" => {
            let clip = spec.clipdata.unwrap_or("").as_bytes();
            body.extend_from_slice(b"DCLP");
            body.push(0);
            body.extend_from_slice(&0u32.to_be_bytes());
            body.push(0);
            body.extend_from_slice(&(clip.len() as u32).to_be_bytes());
            body.extend_from_slice(clip);
        }
        "dinf" => {
            body.extend_from_slice(b"DINF");
            body.extend_from_slice(&spec.xpos.unwrap_or(0).to_be_bytes());
            body.extend_from_slice(&spec.ypos.unwrap_or(0).to_be_bytes());
            body.extend_from_slice(&spec.width.unwrap_or(1920).to_be_bytes());
            body.extend_from_slice(&spec.height.unwrap_or(1080).to_be_bytes());
            body.extend_from_slice(&[0u8; 6]);
        }
        _ => {
            body.extend_from_slice(b"Synergy");
            body.extend_from_slice(&spec.majorver.unwrap_or(1).to_be_bytes());
            body.extend_from_slice(&spec.minorver.unwrap_or(6).to_be_bytes());
            if let Some(name) = spec.clientname
                && !name.is_empty()
            {
                let nb = name.as_bytes();
                body.extend_from_slice(&(nb.len() as u32).to_be_bytes());
                body.extend_from_slice(nb);
            }
        }
    }

    let mut out = Vec::with_capacity(4 + body.len() + payload_bytes.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    out.extend_from_slice(payload_bytes);
    out
}
