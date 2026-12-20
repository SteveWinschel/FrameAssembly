//! Virtual Network Computing Remote Framebuffer Protocol (VNC / RFB 003.008, RFC 6143) Layer 7 wire packet builder.
//!
//! This module synthesizes deterministic on-the-wire Remote Framebuffer (`vnc`) frames over TCP
//! port 5900. When optional fields are omitted, bare `vnc` statements emit the RFC 6143 §7.1.1
//! `RFB 003.008\n` protocol version handshake. Explicit `msgtype` selectors or RFB parameters
//! synthesize `security`, `securityresult`, `clientinit`, `serverinit` (with true-color pixel
//! format and desktop title), `setencodings`, `fbupdatereq`, `keyevent`, `pointerevent`, and
//! `bell` PDUs.
//!
//! Canonical `.frasm` syntax:
//! `a -> b vnc [msgtype <str>] [version <str>] [securitytype <u8>] [width <u16>] [height <u16>] [desktop <str>] [key <u32>] [flags <u8>] [xpos <u16>] [ypos <u16>]`

use crate::ast::*;
use crate::builders::WireContext;
use alloc::format;
use alloc::vec::Vec;

/// Returns `true` when the resolved source port identifies a VNC server display endpoint.
fn is_vnc_server_src(ctx: &WireContext) -> bool {
    let vnc_port = |port: u16| (5900..=5909).contains(&port);
    (vnc_port(ctx.src_port) && !vnc_port(ctx.dst_port))
        || (ctx.src_port < 1024 && ctx.dst_port >= 1024)
}

/// Formats an RFB 12-byte ASCII ProtocolVersion banner (`RFB XXX.YYY\n`).
fn format_rfb_version(ver_opt: Option<&str>) -> [u8; 12] {
    let raw = ver_opt.unwrap_or("003.008").trim();
    let trimmed = raw
        .strip_prefix("RFB ")
        .or_else(|| raw.strip_prefix("rfb "))
        .unwrap_or(raw)
        .trim_end_matches('\n');
    let (major, minor) = if let Some((maj_str, min_str)) = trimmed.split_once('.') {
        (
            maj_str.parse::<u16>().unwrap_or(3).min(999),
            min_str.parse::<u16>().unwrap_or(8).min(999),
        )
    } else {
        (3, 8)
    };
    let banner = format!("RFB {major:03}.{minor:03}\n");
    let mut out = *b"RFB 003.008\n";
    let banner_bytes = banner.as_bytes();
    if banner_bytes.len() == 12 {
        out.copy_from_slice(banner_bytes);
    }
    out
}

/// Appends the standard 16-byte RFC 6143 §7.4 32-bpp little-endian TrueColor pixel format.
fn push_default_pixel_format(packet: &mut Vec<u8>) {
    packet.extend_from_slice(&[
        32, // bits-per-pixel
        24, // depth
        0,  // big-endian-flag (little-endian)
        1,  // true-colour-flag
        0, 255, // red-max (255)
        0, 255, // green-max (255)
        0, 255, // blue-max (255)
        16,  // red-shift
        8,   // green-shift
        0,   // blue-shift
        0, 0, 0, // padding
    ]);
}

/// Builds an RFC 6143 VNC (RFB 003.008) handshake or interaction PDU payload.
///
/// Syntax mapping: `vnc [msgtype <str>] [version <str>] [securitytype <u8>] [width <u16>] [height <u16>] [desktop <str>] [key <u32>] [flags <u8>] [xpos <u16>] [ypos <u16>]`
#[doc(alias = "VNC")]
#[doc(alias = "RFB")]
#[doc(alias = "RFC6143")]
pub fn build_vnc_payload(ctx: &WireContext, spec: &VncSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let inferred = if spec.msg_type.is_some() {
        spec.msg_type.unwrap_or("version")
    } else if spec.desktop.is_some() {
        "serverinit"
    } else if spec.key.is_some() {
        "keyevent"
    } else if spec.xpos.is_some() || spec.ypos.is_some() {
        "pointerevent"
    } else if spec.width.is_some() || spec.height.is_some() {
        "serverinit"
    } else if spec.security_type.is_some() {
        "security"
    } else if spec.flags.is_some() && spec.version.is_none() {
        "clientinit"
    } else {
        "version"
    };

    let norm = inferred.trim().to_ascii_uppercase().replace(['_', '-'], "");
    let mut packet = Vec::new();
    match norm.as_str() {
        "SECURITY" | "SECURITYTYPES" => {
            let security_type = spec.security_type.unwrap_or(1);
            if is_vnc_server_src(ctx) {
                packet.push(1);
                packet.push(security_type);
            } else {
                packet.push(security_type);
            }
        }
        "SECURITYRESULT" => {
            let result = u32::from(spec.flags.unwrap_or(0));
            packet.extend_from_slice(&result.to_be_bytes());
        }
        "CLIENTINIT" => {
            packet.push(spec.flags.unwrap_or(1));
        }
        "SERVERINIT" => {
            let width = spec.width.unwrap_or(1024);
            let height = spec.height.unwrap_or(768);
            let desktop = spec.desktop.unwrap_or("FrameAssembly").as_bytes();
            packet.extend_from_slice(&width.to_be_bytes());
            packet.extend_from_slice(&height.to_be_bytes());
            push_default_pixel_format(&mut packet);
            packet.extend_from_slice(&(desktop.len() as u32).to_be_bytes());
            packet.extend_from_slice(desktop);
        }
        "SETENCODINGS" => {
            packet.push(2);
            packet.push(0);
            packet.extend_from_slice(&4u16.to_be_bytes());
            for enc in [0i32, 1, 5, 16] {
                packet.extend_from_slice(&enc.to_be_bytes());
            }
        }
        "FBUPDATEREQ" | "FRAMEBUFFERUPDATEREQUEST" => {
            let incremental = spec.flags.unwrap_or(0);
            let xpos = spec.xpos.unwrap_or(0);
            let ypos = spec.ypos.unwrap_or(0);
            let width = spec.width.unwrap_or(1024);
            let height = spec.height.unwrap_or(768);
            packet.push(3);
            packet.push(incremental);
            packet.extend_from_slice(&xpos.to_be_bytes());
            packet.extend_from_slice(&ypos.to_be_bytes());
            packet.extend_from_slice(&width.to_be_bytes());
            packet.extend_from_slice(&height.to_be_bytes());
        }
        "KEYEVENT" => {
            let down = spec.flags.unwrap_or(1);
            let key = spec.key.unwrap_or(0x0061);
            packet.push(4);
            packet.push(down);
            packet.extend_from_slice(&[0, 0]);
            packet.extend_from_slice(&key.to_be_bytes());
        }
        "POINTEREVENT" => {
            let mask = spec.flags.unwrap_or(0);
            let xpos = spec.xpos.unwrap_or(0);
            let ypos = spec.ypos.unwrap_or(0);
            packet.push(5);
            packet.push(mask);
            packet.extend_from_slice(&xpos.to_be_bytes());
            packet.extend_from_slice(&ypos.to_be_bytes());
        }
        "BELL" => {
            packet.push(2);
        }
        _ => {
            packet.extend_from_slice(&format_rfb_version(spec.version));
        }
    }

    if !payload_bytes.is_empty() {
        packet.extend_from_slice(payload_bytes);
    }
    packet
}
