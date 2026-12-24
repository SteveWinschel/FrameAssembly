//! Emerson Control Techniques ECMP (`ecmp`) Abstract Syntax Tree definitions.
//!
//! Standard: Emerson / Control Techniques ECMP (TCP/UDP 6160). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;

/// Emerson Control Techniques ECMP (`ecmp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EcmpSpec {
    /// Destination address scheme ('ecmp.destination_address'). (`dstscheme`, range/enum: `0..=255`).
    pub dstscheme: Option<u8>,
    /// Source address scheme ('ecmp.source_address'). (`srcscheme`, range/enum: `0..=255`).
    pub srcscheme: Option<u8>,
    /// Transaction ID ('ecmp.transactionID'). (`txid`, range/enum: `0..=255`).
    pub txid: Option<u8>,
    /// Chunks allowed nibble ('ecmp.chunking'). (`chunks`, range/enum: `0..=15`).
    pub chunks: Option<u8>,
    /// Maximum response size ('ecmp.response_size'). (`maxresp`, range/enum: `0..=4095`).
    pub maxresp: Option<u16>,
    /// Command ID ('0'=Identify, 'ecmp.command'). (`command`, range/enum: `0..=127`).
    pub command: Option<u8>,
    /// Request/Response bit ('ecmp.type'). (`isresponse`, range/enum: `bool`).
    pub isresponse: Option<bool>,
    /// Option code ('0'=End of Options, 'ecmp.option'). (`option`, range/enum: `0..=255`).
    pub option: Option<u8>,
    /// Attribute count ('ecmp.attribute_number'). (`attrcount`, range/enum: `0..=255`).
    pub attrcount: Option<u8>,
    /// Drive parameter menu index ('ecmp.address_scheme.menu'). (`menu`, range/enum: `0..=65535`).
    pub menu: Option<u16>,
    /// Drive parameter index ('ecmp.address_scheme.parameter'). (`param`, range/enum: `0..=65535`).
    pub param: Option<u16>,
    /// Option module slot ('ecmp.address_scheme.slot'). (`slot`, range/enum: `0..=255`).
    pub slot: Option<u8>,
    /// UDP cyclic link number ('ecmp.link_num_display'). (`linknum`, range/enum: `0..=127`).
    pub linknum: Option<u8>,
}

impl<'a> EcmpSpec {
    /// Applies a single parsed `ecmp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("dstscheme", FieldVal::U64(v)) => {
                self.dstscheme = Some(u8::try_from(*v).map_err(|_| "dstscheme out of range")?)
            }
            ("srcscheme", FieldVal::U64(v)) => {
                self.srcscheme = Some(u8::try_from(*v).map_err(|_| "srcscheme out of range")?)
            }
            ("txid", FieldVal::U64(v)) => {
                self.txid = Some(u8::try_from(*v).map_err(|_| "txid out of range")?)
            }
            ("chunks", FieldVal::U64(v)) => {
                self.chunks = Some(u8::try_from(*v).map_err(|_| "chunks out of range")?)
            }
            ("maxresp", FieldVal::U64(v)) => {
                self.maxresp = Some(u16::try_from(*v).map_err(|_| "maxresp out of range")?)
            }
            ("command", FieldVal::U64(v)) => {
                self.command = Some(u8::try_from(*v).map_err(|_| "command out of range")?)
            }
            ("isresponse", FieldVal::Bool(v)) => self.isresponse = Some(*v),
            ("isresponse", FieldVal::Flag) => self.isresponse = Some(true),
            ("option", FieldVal::U64(v)) => {
                self.option = Some(u8::try_from(*v).map_err(|_| "option out of range")?)
            }
            ("attrcount", FieldVal::U64(v)) => {
                self.attrcount = Some(u8::try_from(*v).map_err(|_| "attrcount out of range")?)
            }
            ("menu", FieldVal::U64(v)) => {
                self.menu = Some(u16::try_from(*v).map_err(|_| "menu out of range")?)
            }
            ("param", FieldVal::U64(v)) => {
                self.param = Some(u16::try_from(*v).map_err(|_| "param out of range")?)
            }
            ("slot", FieldVal::U64(v)) => {
                self.slot = Some(u8::try_from(*v).map_err(|_| "slot out of range")?)
            }
            ("linknum", FieldVal::U64(v)) => {
                self.linknum = Some(u8::try_from(*v).map_err(|_| "linknum out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
