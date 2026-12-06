//! ONC-RPC Portmapper / rpcbind v2 (RFC 1833) Layer 7 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for RFC 1833 ONC-RPC
//! Portmapper v2 (`portmap`) packets over UDP (`111`), TCP (`111` with 4-byte RFC 5531 record
//! marking `0x8000_0000 | len`), or SCTP (`transport sctp`). ONC-RPC Calls carrying Program
//! `100000` version `2` match both on port `111` and during custom-port signature fallback,
//! whereas Portmapper Replies match strictly when either port is `111` to avoid stealing
//! unrelated RPC reply streams.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::{Protocol, TransportProto};
use crate::reverse::{ProtocolDissection, be_u32, sd_tp};

/// ONC-RPC Portmapper v2 program number (`PMAPPROG`, RFC 1833).
const PMAP_PROG: u32 = 100_000;

/// ONC-RPC Portmapper protocol version (`PMAPVERS`).
const PMAP_VERS: u32 = 2;

/// Default ONC-RPC transaction ID emitted by [`crate::builders::l7::build_portmap_payload`].
const DEFAULT_XID: u32 = 0x1234_5678;

/// Default target RPC program (`100003`, NFS) inside `struct mapping`.
const DEFAULT_PROG: u32 = 100_003;

/// Strips the optional 4-byte RFC 5531 TCP record marker and derives explicit transport.
fn unwrap_rpc_frame(
    transport: TransportProto,
    payload: &[u8],
) -> Option<(&[u8], Option<TransportProto>)> {
    match transport {
        TransportProto::Tcp => {
            if payload.len() < 8 {
                return None;
            }
            let rm = be_u32(payload, 0);
            if (rm & 0x8000_0000) == 0 {
                return None;
            }
            let frag_len = (rm & 0x7fff_ffff) as usize;
            let body = payload.get(4..)?;
            if body.len() != frag_len {
                return None;
            }
            Some((body, Some(TransportProto::Tcp)))
        }
        TransportProto::Udp => Some((payload, None)),
        tp if tp.is_universal_carrier() => Some((payload, Some(tp))),
        _ => None,
    }
}

/// Appends optional `xid`, `prog`, `vers`, `prot`, and `port` modifiers when non-default.
fn append_mapping_mods(
    tokens: &mut String,
    prog: u32,
    vers: u32,
    prot: u32,
    port: Option<(u32, u32)>,
) {
    if prog != DEFAULT_PROG {
        let _ = write!(tokens, " prog {prog}");
    }
    if vers != 3 {
        let _ = write!(tokens, " vers {vers}");
    }
    if prot != 6 {
        let _ = write!(tokens, " prot {prot}");
    }
    if let Some((actual_port, default_port)) = port
        && actual_port != default_port
    {
        let _ = write!(tokens, " port {actual_port}");
    }
}

/// Decompiles an RFC 1833 `portmap` Call or Reply packet into a [`ProtocolDissection`].
pub(crate) fn dissect_portmap(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    let (rpc, explicit_transport) = unwrap_rpc_frame(transport, payload)?;
    if rpc.len() < 20 {
        return None;
    }

    let xid = be_u32(rpc, 0);
    let msg_type = be_u32(rpc, 4);

    if msg_type == 0 {
        // ONC-RPC Call: require PMAPPROG (100000) v2 + AUTH_NONE credentials and verifier.
        if rpc.len() < 40 {
            return None;
        }
        let rpcvers = be_u32(rpc, 8);
        let prog = be_u32(rpc, 12);
        let vers = be_u32(rpc, 16);
        let proc_num = be_u32(rpc, 20);
        if rpcvers != 2
            || prog != PMAP_PROG
            || vers != PMAP_VERS
            || proc_num > 4
            || rpc.get(24..40) != Some(&[0u8; 16])
        {
            return None;
        }

        let body = rpc.get(40..)?;
        let mut tokens = String::from("portmap");
        match proc_num {
            0 | 4 => {
                if !body.is_empty() {
                    return None;
                }
                tokens.push_str(if proc_num == 0 { " null" } else { " dump" });
                if xid != DEFAULT_XID {
                    let _ = write!(tokens, " xid 0x{xid:08x}");
                }
            }
            1..=3 => {
                if body.len() != 16 {
                    return None;
                }
                match proc_num {
                    1 => tokens.push_str(" set"),
                    2 => tokens.push_str(" unset"),
                    _ => {} // getport is the default procedure
                }
                if xid != DEFAULT_XID {
                    let _ = write!(tokens, " xid 0x{xid:08x}");
                }
                let m_prog = be_u32(body, 0);
                let m_vers = be_u32(body, 4);
                let m_prot = be_u32(body, 8);
                let m_port = be_u32(body, 12);
                let default_call_port = if proc_num == 1 { 2049 } else { 0 };
                append_mapping_mods(
                    &mut tokens,
                    m_prog,
                    m_vers,
                    m_prot,
                    Some((m_port, default_call_port)),
                );
            }
            _ => return None,
        }

        return Some(sd_tp(
            Protocol::Portmap,
            tokens,
            Vec::new(),
            explicit_transport,
        ));
    }

    // ONC-RPC Reply lacks program number on wire: match strictly on port 111.
    if msg_type != 1 || (src_port != 111 && dst_port != 111) || rpc.len() < 24 {
        return None;
    }
    let reply_stat = be_u32(rpc, 8);
    let accept_stat = be_u32(rpc, 20);
    if reply_stat != 0 || accept_stat != 0 || rpc.get(12..20) != Some(&[0u8; 8]) {
        return None;
    }

    let is_server_src = src_port == 111 || (src_port < 1024 && dst_port >= 1024);
    let body = rpc.get(24..)?;
    let mut tokens = String::from("portmap");

    match body.len() {
        0 => {
            tokens.push_str(" null");
            if !is_server_src {
                tokens.push_str(" reply");
            }
            if xid != DEFAULT_XID {
                let _ = write!(tokens, " xid 0x{xid:08x}");
            }
        }
        4 => {
            if !is_server_src {
                tokens.push_str(" reply");
            }
            if xid != DEFAULT_XID {
                let _ = write!(tokens, " xid 0x{xid:08x}");
            }
            let port = be_u32(body, 0);
            if port != 2049 {
                let _ = write!(tokens, " port {port}");
            }
        }
        24 => {
            let value_follows = be_u32(body, 0);
            let next_follows = be_u32(body, 20);
            if value_follows != 1 || next_follows != 0 {
                return None;
            }
            tokens.push_str(" dump");
            if !is_server_src {
                tokens.push_str(" reply");
            }
            if xid != DEFAULT_XID {
                let _ = write!(tokens, " xid 0x{xid:08x}");
            }
            let m_prog = be_u32(body, 4);
            let m_vers = be_u32(body, 8);
            let m_prot = be_u32(body, 12);
            let m_port = be_u32(body, 16);
            append_mapping_mods(&mut tokens, m_prog, m_vers, m_prot, Some((m_port, 2049)));
        }
        _ => return None,
    }

    Some(sd_tp(
        Protocol::Portmap,
        tokens,
        Vec::new(),
        explicit_transport,
    ))
}
