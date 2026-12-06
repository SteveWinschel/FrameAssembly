//! Ethernet POWERLINK (EPL, EPSG DS 301) Layer 2 AST definitions.
//!
//! Defines [`EplSpec`], the abstract syntax tree node for EPSG DS 301 Ethernet POWERLINK (`epl`)
//! real-time industrial Ethernet frames transmitted directly over Ethernet II (`EtherType =
//! 0x88AB`) targeting multicast `01:11:1E:00:00:01` by default. Supports Start of Cycle (`soc`,
//! `0x01` default), PollRequest (`preq`, `0x03`), PollResponse (`pres`, `0x04`), Start of
//! Asynchronous (`soa`, `0x05`), and Asynchronous Send (`asnd`, `0x06`) with 8-bit `dstnode`
//! and `srcnode` POWERLINK node IDs (`1..=239` CNs, `240` MN, `255` broadcast).
//!
//! Canonical `.frasm` syntax:
//! `a -> b epl [soc|preq|pres|soa|asnd] [dstnode <u8>] [srcnode <u8>]`

/// Ethernet POWERLINK (`epl`, EPSG DS 301, EtherType `0x88AB`) frame specification.
///
/// Syntax mapping: `epl [soc|preq|pres|soa|asnd] [dstnode <u8>] [srcnode <u8>]`
#[doc(alias = "epl")]
#[doc(alias = "POWERLINK")]
#[doc(alias = "0x88AB")]
#[doc(alias = "soc")]
#[doc(alias = "preq")]
#[doc(alias = "pres")]
#[doc(alias = "soa")]
#[doc(alias = "asnd")]
#[doc(alias = "dstnode")]
#[doc(alias = "srcnode")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EplSpec<'a> {
    /// POWERLINK `MessageType` keyword (`soc`, `preq`, `pres`, `soa`, or `asnd`; default `soc`).
    pub msg_type: Option<&'a str>,
    /// 8-bit POWERLINK destination node ID (`dstnode <u8>`, default `255` broadcast / `1` PReq / `240` ASnd).
    pub dst_node: Option<u8>,
    /// 8-bit POWERLINK source node ID (`srcnode <u8>`, default `240` Managing Node / `1` Controlled Node).
    pub src_node: Option<u8>,
}
