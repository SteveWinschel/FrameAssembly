//! Xerox Network Systems IDP (XNS) (`xnsidp`) Abstract Syntax Tree definitions.
//!
//! Standard: Xerox System Integration Standard XSIS 028112. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// Xerox Network Systems IDP (XNS) (`xnsidp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct XnsidpSpec {
    /// XNS checksum (0xFFFF = none) (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
    /// Total IDP packet length (`length`, range/enum: `30..576`).
    pub length: Option<u16>,
    /// Transport control hop count (`hops`, range/enum: `0..15`).
    pub hops: Option<u8>,
    /// Packet type (1=RIP, 2=Echo, 3=Error, 4=PEP, 5=SPP) (`pkttype`, range/enum: `0..255`).
    pub pkttype: Option<u8>,
    /// Destination XNS network number (`dstnet`, range/enum: `0..4294967295`).
    pub dstnet: Option<u32>,
    /// Destination 48-bit host ID (`dsthost`, range/enum: `MAC`).
    pub dsthost: Option<[u8; 6]>,
    /// Destination socket (`dstsock`, range/enum: `0..65535`).
    pub dstsock: Option<u16>,
    /// Source XNS network number (`srcnet`, range/enum: `0..4294967295`).
    pub srcnet: Option<u32>,
    /// Source 48-bit host ID (`srchost`, range/enum: `MAC`).
    pub srchost: Option<[u8; 6]>,
    /// Source socket (`srcsock`, range/enum: `0..65535`).
    pub srcsock: Option<u16>,
    /// Shorthand for pkttype=1 (`rip`, range/enum: `bool`).
    pub rip: Option<bool>,
    /// Shorthand for pkttype=2 (`echo`, range/enum: `bool`).
    pub echo: Option<bool>,
    /// Shorthand for pkttype=4 (`pep`, range/enum: `bool`).
    pub pep: Option<bool>,
    /// Shorthand for pkttype=5 (`spp`, range/enum: `bool`).
    pub spp: Option<bool>,
}

impl<'a> XnsidpSpec {
    /// Applies a single parsed `xnsidp` modifier onto this specification.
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
            ("dsthost", FieldVal::Mac(v)) => self.dsthost = Some(*v),
            ("dstsock", FieldVal::U64(v)) => {
                self.dstsock = Some(u16::try_from(*v).map_err(|_| "dstsock out of range")?)
            }
            ("srcnet", FieldVal::U64(v)) => {
                self.srcnet = Some(u32::try_from(*v).map_err(|_| "srcnet out of range")?)
            }
            ("srchost", FieldVal::Mac(v)) => self.srchost = Some(*v),
            ("srcsock", FieldVal::U64(v)) => {
                self.srcsock = Some(u16::try_from(*v).map_err(|_| "srcsock out of range")?)
            }
            ("rip", FieldVal::Bool(v)) => self.rip = Some(*v),
            ("rip", FieldVal::Flag) => self.rip = Some(true),
            ("echo", FieldVal::Bool(v)) => self.echo = Some(*v),
            ("echo", FieldVal::Flag) => self.echo = Some(true),
            ("pep", FieldVal::Bool(v)) => self.pep = Some(*v),
            ("pep", FieldVal::Flag) => self.pep = Some(true),
            ("spp", FieldVal::Bool(v)) => self.spp = Some(*v),
            ("spp", FieldVal::Flag) => self.spp = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
