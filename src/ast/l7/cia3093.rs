//! CiA 309-3 CANopen ASCII Gateway (`cia3093`) Abstract Syntax Tree definitions.
//!
//! Standard: CiA 309-3 v3.0.0 (<https://www.can-cia.org/can-knowledge/cia-309-series/>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// CiA 309-3 CANopen ASCII Gateway (`cia3093`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Cia3093Spec<'a> {
    /// Sequence number in brackets '(n)' (`seqno`, range/enum: `0..2^32-1`).
    pub seqno: Option<u32>,
    /// Optional CAN network number (`netnum`, range/enum: `0..=65535`).
    pub netnum: Option<u16>,
    /// CANopen node ID (`nodeid`, range/enum: `0..=127`).
    pub nodeid: Option<u8>,
    /// CiA 309-3 ASCII verb (`command`, range/enum: `read|write|start|stop|preop|reset|enable|disable|info`).
    pub command: Option<&'a str>,
    /// Object dictionary index (`index`, range/enum: `0..=65535`).
    pub index: Option<u16>,
    /// Object dictionary subindex (`subindex`, range/enum: `0..=255`).
    pub subindex: Option<u8>,
    /// Value datatype token (`datatype`, range/enum: `b|i8|i16|i32|u8|u16|u32|r32|vs|os`).
    pub datatype: Option<&'a str>,
    /// Write value or response value (`value`, range/enum: `ASCII`).
    pub value: Option<&'a str>,
    /// Full ASCII response override (`response`, range/enum: `ASCII`).
    pub response: Option<&'a str>,
}

impl<'a> Cia3093Spec<'a> {
    /// Applies a single parsed `cia3093` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u32::try_from(*v).map_err(|_| "seqno out of range")?);
            }
            ("netnum", FieldVal::U64(v)) => {
                self.netnum = Some(u16::try_from(*v).map_err(|_| "netnum out of range")?);
            }
            ("nodeid", FieldVal::U64(v)) => {
                self.nodeid = Some(u8::try_from(*v).map_err(|_| "nodeid out of range")?);
            }
            ("command", FieldVal::Str(v)) => self.command = Some(*v),
            ("index", FieldVal::U64(v)) => {
                self.index = Some(u16::try_from(*v).map_err(|_| "index out of range")?);
            }
            ("subindex", FieldVal::U64(v)) => {
                self.subindex = Some(u8::try_from(*v).map_err(|_| "subindex out of range")?);
            }
            ("datatype", FieldVal::Str(v)) => self.datatype = Some(*v),
            ("value", FieldVal::Str(v)) => self.value = Some(*v),
            ("response", FieldVal::Str(v)) => self.response = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
