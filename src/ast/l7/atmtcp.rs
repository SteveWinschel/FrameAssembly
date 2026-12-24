//! ATM over TCP (ATMTCP) (`atmtcp`) Abstract Syntax Tree definitions.
//!
//! Standard: Linux atm-tools ATMTCP (IANA TCP 2812). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ATM over TCP (ATMTCP) (`atmtcp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AtmtcpSpec {
    /// Virtual Path Identifier (`vpi`, range/enum: `0..4095`).
    pub vpi: Option<u16>,
    /// Virtual Channel Identifier (`vci`, range/enum: `0..65535`).
    pub vci: Option<u16>,
    /// Payload length (0xFFFFFFFF = control command) (`length`, range/enum: `0..65535`).
    pub length: Option<u32>,
    /// Emit ATMTCP control frame (`control`, range/enum: `bool`).
    pub control: Option<bool>,
    /// Control command code (`cmdtype`, range/enum: `0..255`).
    pub cmdtype: Option<u32>,
    /// Control command result (`result`, range/enum: `0..255`).
    pub result: Option<u32>,
    /// QoS traffic class (`qosclass`, range/enum: `0..5`).
    pub qosclass: Option<u8>,
    /// Peak Cell Rate (`pcr`, range/enum: `0..4294967295`).
    pub pcr: Option<u32>,
    /// AAL5 PDU payload bytes (`body`, range/enum: `hex`).
    pub body: Option<Vec<u8>>,
    /// Optional pad bytes (`padlen`, range/enum: `0..1024`).
    pub padlen: Option<u16>,
}

impl<'a> AtmtcpSpec {
    /// Applies a single parsed `atmtcp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("vpi", FieldVal::U64(v)) => {
                self.vpi = Some(u16::try_from(*v).map_err(|_| "vpi out of range")?)
            }
            ("vci", FieldVal::U64(v)) => {
                self.vci = Some(u16::try_from(*v).map_err(|_| "vci out of range")?)
            }
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u32::try_from(*v).map_err(|_| "length out of range")?)
            }
            ("control", FieldVal::Bool(v)) => self.control = Some(*v),
            ("control", FieldVal::Flag) => self.control = Some(true),
            ("cmdtype", FieldVal::U64(v)) => {
                self.cmdtype = Some(u32::try_from(*v).map_err(|_| "cmdtype out of range")?)
            }
            ("result", FieldVal::U64(v)) => {
                self.result = Some(u32::try_from(*v).map_err(|_| "result out of range")?)
            }
            ("qosclass", FieldVal::U64(v)) => {
                self.qosclass = Some(u8::try_from(*v).map_err(|_| "qosclass out of range")?)
            }
            ("pcr", FieldVal::U64(v)) => {
                self.pcr = Some(u32::try_from(*v).map_err(|_| "pcr out of range")?)
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            ("padlen", FieldVal::U64(v)) => {
                self.padlen = Some(u16::try_from(*v).map_err(|_| "padlen out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
