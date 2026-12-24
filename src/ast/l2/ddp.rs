//! AppleTalk Datagram Delivery Protocol (DDP) (`ddp`) Abstract Syntax Tree definitions.
//!
//! Standard: Inside AppleTalk (2nd Ed.) Ch. 4. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// AppleTalk Datagram Delivery Protocol (DDP) (`ddp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DdpSpec {
    /// 4-bit hop count (`hops`, range/enum: `0..15`).
    pub hops: Option<u8>,
    /// 10-bit datagram length (`length`, range/enum: `13..599`).
    pub length: Option<u16>,
    /// DDP checksum (0 = omitted) (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
    /// Destination network number (`dstnet`, range/enum: `0..65535`).
    pub dstnet: Option<u16>,
    /// Source network number (`srcnet`, range/enum: `0..65535`).
    pub srcnet: Option<u16>,
    /// Destination node ID (`dstnode`, range/enum: `0..255`).
    pub dstnode: Option<u8>,
    /// Source node ID (`srcnode`, range/enum: `0..255`).
    pub srcnode: Option<u8>,
    /// Destination DDP socket (`dstsock`, range/enum: `0..255`).
    pub dstsock: Option<u8>,
    /// Source DDP socket (`srcsock`, range/enum: `0..255`).
    pub srcsock: Option<u8>,
    /// DDP type (1=RTMP, 2=NBP, 3=ATP, 4=AEP, 6=ZIP, 11=ADSP) (`ddptype`, range/enum: `0..255`).
    pub ddptype: Option<u8>,
    /// Shorthand for ddptype=1 (`rtmp`, range/enum: `bool`).
    pub rtmp: Option<bool>,
    /// Shorthand for ddptype=2 (`nbp`, range/enum: `bool`).
    pub nbp: Option<bool>,
    /// Shorthand for ddptype=3 (`atp`, range/enum: `bool`).
    pub atp: Option<bool>,
    /// Shorthand for ddptype=6 (`zip`, range/enum: `bool`).
    pub zip: Option<bool>,
}

impl<'a> DdpSpec {
    /// Applies a single parsed `ddp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("hops", FieldVal::U64(v)) => {
                self.hops = Some(u8::try_from(*v).map_err(|_| "hops out of range")?)
            }
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u16::try_from(*v).map_err(|_| "length out of range")?)
            }
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u16::try_from(*v).map_err(|_| "checksum out of range")?)
            }
            ("dstnet", FieldVal::U64(v)) => {
                self.dstnet = Some(u16::try_from(*v).map_err(|_| "dstnet out of range")?)
            }
            ("srcnet", FieldVal::U64(v)) => {
                self.srcnet = Some(u16::try_from(*v).map_err(|_| "srcnet out of range")?)
            }
            ("dstnode", FieldVal::U64(v)) => {
                self.dstnode = Some(u8::try_from(*v).map_err(|_| "dstnode out of range")?)
            }
            ("srcnode", FieldVal::U64(v)) => {
                self.srcnode = Some(u8::try_from(*v).map_err(|_| "srcnode out of range")?)
            }
            ("dstsock", FieldVal::U64(v)) => {
                self.dstsock = Some(u8::try_from(*v).map_err(|_| "dstsock out of range")?)
            }
            ("srcsock", FieldVal::U64(v)) => {
                self.srcsock = Some(u8::try_from(*v).map_err(|_| "srcsock out of range")?)
            }
            ("ddptype", FieldVal::U64(v)) => {
                self.ddptype = Some(u8::try_from(*v).map_err(|_| "ddptype out of range")?)
            }
            ("rtmp", FieldVal::Bool(v)) => self.rtmp = Some(*v),
            ("rtmp", FieldVal::Flag) => self.rtmp = Some(true),
            ("nbp", FieldVal::Bool(v)) => self.nbp = Some(*v),
            ("nbp", FieldVal::Flag) => self.nbp = Some(true),
            ("atp", FieldVal::Bool(v)) => self.atp = Some(*v),
            ("atp", FieldVal::Flag) => self.atp = Some(true),
            ("zip", FieldVal::Bool(v)) => self.zip = Some(*v),
            ("zip", FieldVal::Flag) => self.zip = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
