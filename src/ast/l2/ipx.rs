//! Novell Internetwork Packet Exchange (IPX) (`ipx`) Abstract Syntax Tree definitions.
//!
//! Standard: Novell IPX Specification / RFC 1234. Layer: `L2` (`L2OptionalUdp`).

use crate::ast::field_bag::FieldVal;

/// Novell Internetwork Packet Exchange (IPX) (`ipx`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IpxSpec {
    /// IPX checksum (0xFFFF = disabled) (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
    /// Total IPX packet length (`length`, range/enum: `30..65535`).
    pub length: Option<u16>,
    /// Transport control hop count (`hops`, range/enum: `0..255`).
    pub hops: Option<u8>,
    /// Packet type (0=Unk, 1=RIP, 4=PEP, 5=SPX, 17=NCP) (`pkttype`, range/enum: `0..255`).
    pub pkttype: Option<u8>,
    /// Destination IPX network number (`dstnet`, range/enum: `0..4294967295`).
    pub dstnet: Option<u32>,
    /// Destination IPX node (MAC) (`dstnode`, range/enum: `MAC`).
    pub dstnode: Option<[u8; 6]>,
    /// Destination IPX socket (`dstsock`, range/enum: `0..65535`).
    pub dstsock: Option<u16>,
    /// Source IPX network number (`srcnet`, range/enum: `0..4294967295`).
    pub srcnet: Option<u32>,
    /// Source IPX node (MAC) (`srcnode`, range/enum: `MAC`).
    pub srcnode: Option<[u8; 6]>,
    /// Source IPX socket (`srcsock`, range/enum: `0..65535`).
    pub srcsock: Option<u16>,
    /// Shorthand for pkttype=1, dstsock=0x0453 (`rip`, range/enum: `bool`).
    pub rip: Option<bool>,
    /// Shorthand for dstsock=0x0452 (`sap`, range/enum: `bool`).
    pub sap: Option<bool>,
    /// Shorthand for pkttype=5 (`spx`, range/enum: `bool`).
    pub spx: Option<bool>,
    /// Shorthand for pkttype=17, dstsock=0x0451 (`ncp`, range/enum: `bool`).
    pub ncp: Option<bool>,
}

impl<'a> IpxSpec {
    /// Applies a single parsed `ipx` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u16::try_from(*v).map_err(|_| "checksum out of range")?)
            }
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u16::try_from(*v).map_err(|_| "length out of range")?)
            }
            ("hops", FieldVal::U64(v)) => {
                self.hops = Some(u8::try_from(*v).map_err(|_| "hops out of range")?)
            }
            ("pkttype", FieldVal::U64(v)) => {
                self.pkttype = Some(u8::try_from(*v).map_err(|_| "pkttype out of range")?)
            }
            ("dstnet", FieldVal::U64(v)) => {
                self.dstnet = Some(u32::try_from(*v).map_err(|_| "dstnet out of range")?)
            }
            ("dstnode", FieldVal::Mac(v)) => self.dstnode = Some(*v),
            ("dstsock", FieldVal::U64(v)) => {
                self.dstsock = Some(u16::try_from(*v).map_err(|_| "dstsock out of range")?)
            }
            ("srcnet", FieldVal::U64(v)) => {
                self.srcnet = Some(u32::try_from(*v).map_err(|_| "srcnet out of range")?)
            }
            ("srcnode", FieldVal::Mac(v)) => self.srcnode = Some(*v),
            ("srcsock", FieldVal::U64(v)) => {
                self.srcsock = Some(u16::try_from(*v).map_err(|_| "srcsock out of range")?)
            }
            ("rip", FieldVal::Bool(v)) => self.rip = Some(*v),
            ("rip", FieldVal::Flag) => self.rip = Some(true),
            ("sap", FieldVal::Bool(v)) => self.sap = Some(*v),
            ("sap", FieldVal::Flag) => self.sap = Some(true),
            ("spx", FieldVal::Bool(v)) => self.spx = Some(*v),
            ("spx", FieldVal::Flag) => self.spx = Some(true),
            ("ncp", FieldVal::Bool(v)) => self.ncp = Some(*v),
            ("ncp", FieldVal::Flag) => self.ncp = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
