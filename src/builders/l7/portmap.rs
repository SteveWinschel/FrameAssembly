//! ONC-RPC Portmapper / rpcbind v2 (RFC 1833) Layer 7 wire builder.
//!
//! Serializes RFC 1833 ONC-RPC v2 Program `100000` (`PMAPPROG`), Version `2` (`PMAPVERS`) Call and
//! Reply messages for procedures `NULL` (`0`), `SET` (`1`), `UNSET` (`2`), `GETPORT` (`3`, default),
//! and `DUMP` (`4`). Frames carried directly over UDP port `111` (or SCTP) emit raw XDR-encoded
//! ONC-RPC payloads, while TCP transport (`transport tcp`) prepends a 4-byte RFC 5531 record
//! marker (`0x8000_0000 | rpc_len`).

use alloc::vec::Vec;

use crate::ast::{PortmapSpec, TransportProto};
use crate::builders::WireContext;

/// ONC-RPC Portmapper v2 program number (`PMAPPROG`, RFC 1833).
const PMAP_PROG: u32 = 100_000;

/// ONC-RPC Portmapper protocol version (`PMAPVERS`).
const PMAP_VERS: u32 = 2;

/// Default target program queried or advertised in `struct mapping` (NFSv3 `100003`).
const DEFAULT_TARGET_PROG: u32 = 100_003;

/// Builds a Portmapper v2 (`portmap`, RFC 1833) ONC-RPC wire payload from [`WireContext`] and [`PortmapSpec`].
pub fn build_portmap_payload(
    ctx: &WireContext,
    spec: &PortmapSpec<'_>,
    _payload: &[u8],
) -> Vec<u8> {
    let proc_num: u32 = match spec.procedure {
        Some("null") => 0,
        Some("set") => 1,
        Some("unset") => 2,
        Some("dump") => 4,
        _ => 3, // getport default
    };

    let is_server_src = ctx.src_port == 111 || (ctx.src_port < 1024 && ctx.dst_port >= 1024);
    let is_reply = match spec.msg_type {
        Some("reply") => true,
        _ => is_server_src,
    };

    let xid = spec.xid.unwrap_or(0x1234_5678);
    let target_prog = spec.prog.unwrap_or(DEFAULT_TARGET_PROG);
    let target_vers = spec.vers.unwrap_or(3);
    let target_prot = spec.prot.unwrap_or(6);
    let call_port = spec.port.unwrap_or(if proc_num == 1 { 2049 } else { 0 });
    let reply_port = spec.port.unwrap_or(2049);

    let mut rpc = Vec::with_capacity(64);
    rpc.extend_from_slice(&xid.to_be_bytes());

    if !is_reply {
        rpc.extend_from_slice(&0u32.to_be_bytes()); // CALL
        rpc.extend_from_slice(&2u32.to_be_bytes()); // RPC version 2
        rpc.extend_from_slice(&PMAP_PROG.to_be_bytes());
        rpc.extend_from_slice(&PMAP_VERS.to_be_bytes());
        rpc.extend_from_slice(&proc_num.to_be_bytes());
        rpc.extend_from_slice(&[0u8; 16]); // cred AUTH_NONE + verf AUTH_NONE

        if matches!(proc_num, 1..=3) {
            rpc.extend_from_slice(&target_prog.to_be_bytes());
            rpc.extend_from_slice(&target_vers.to_be_bytes());
            rpc.extend_from_slice(&target_prot.to_be_bytes());
            rpc.extend_from_slice(&call_port.to_be_bytes());
        }
    } else {
        rpc.extend_from_slice(&1u32.to_be_bytes()); // REPLY
        rpc.extend_from_slice(&0u32.to_be_bytes()); // MSG_ACCEPTED
        rpc.extend_from_slice(&[0u8; 8]); // verf AUTH_NONE
        rpc.extend_from_slice(&0u32.to_be_bytes()); // SUCCESS

        match proc_num {
            0 => {} // NULL returns void
            1 | 2 => {
                // SET / UNSET returns XDR bool TRUE (1)
                rpc.extend_from_slice(&1u32.to_be_bytes());
            }
            4 => {
                // DUMP returns optional list node (value_follows=1, mapping, value_follows=0)
                rpc.extend_from_slice(&1u32.to_be_bytes());
                rpc.extend_from_slice(&target_prog.to_be_bytes());
                rpc.extend_from_slice(&target_vers.to_be_bytes());
                rpc.extend_from_slice(&target_prot.to_be_bytes());
                rpc.extend_from_slice(&reply_port.to_be_bytes());
                rpc.extend_from_slice(&0u32.to_be_bytes());
            }
            _ => {
                // GETPORT returns unsigned port
                rpc.extend_from_slice(&reply_port.to_be_bytes());
            }
        }
    }

    if ctx.transport == Some(TransportProto::Tcp) {
        let mut framed = Vec::with_capacity(4 + rpc.len());
        let rm = 0x8000_0000 | (rpc.len() as u32);
        framed.extend_from_slice(&rm.to_be_bytes());
        framed.extend_from_slice(&rpc);
        framed
    } else {
        rpc
    }
}
