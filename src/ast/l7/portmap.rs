//! ONC-RPC Portmapper / rpcbind v2 (RFC 1833) Layer 7 AST definitions.
//!
//! Defines the [`PortmapSpec`] AST specification for RFC 1833 ONC-RPC Program `100000` (`PMAPPROG`)
//! version `2` (`PMAPVERS`) port-mapping queries and replies carried over UDP port `111` by default
//! or TCP port `111` with a 4-byte record-marking fragment header (`transport tcp`). Supports
//! procedures `null` (`0`), `set` (`1`), `unset` (`2`), `getport` (`3`, default), and `dump` (`4`),
//! along with `reply` message framing, ONC-RPC transaction IDs (`xid`), and `struct mapping`
//! fields (`prog`, `vers`, `prot`, `port`).
//!
//! Canonical `.frasm` syntax:
//! `c -> s portmap [null|set|unset|getport|dump] [reply] [xid <u32>] [prog <u32>] [vers <u32>] [prot <u32>] [port <u32>]`

/// RFC 1833 ONC-RPC Portmapper v2 (`portmap`, Program `100000`) specification.
///
/// Syntax mapping: `portmap [null|set|unset|getport|dump] [reply] [xid <u32>] [prog <u32>] [vers <u32>] [prot <u32>] [port <u32>]`
#[doc(alias = "portmap")]
#[doc(alias = "rpcbind")]
#[doc(alias = "PMAP")]
#[doc(alias = "RFC 1833")]
#[doc(alias = "RFC1833")]
#[doc(alias = "null")]
#[doc(alias = "set")]
#[doc(alias = "unset")]
#[doc(alias = "getport")]
#[doc(alias = "dump")]
#[doc(alias = "reply")]
#[doc(alias = "xid")]
#[doc(alias = "prog")]
#[doc(alias = "vers")]
#[doc(alias = "prot")]
#[doc(alias = "port")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PortmapSpec<'a> {
    /// Portmap v2 procedure selector (`null`, `set`, `unset`, `getport`, or `dump`).
    pub procedure: Option<&'a str>,
    /// ONC-RPC message direction (`call` or `reply`).
    pub msg_type: Option<&'a str>,
    /// 32-bit ONC-RPC transaction identifier (`xid <u32>`, default `0x12345678`).
    pub xid: Option<u32>,
    /// Target RPC program number inside `struct mapping` (default `100003` for NFS).
    pub prog: Option<u32>,
    /// Target RPC program version inside `struct mapping` (default `3`).
    pub vers: Option<u32>,
    /// IP transport protocol number inside `struct mapping` (default `6` for TCP).
    pub prot: Option<u32>,
    /// Transport port number inside `struct mapping` or reply result.
    pub port: Option<u32>,
}
