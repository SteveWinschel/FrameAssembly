//! Erlang Port Mapper Daemon (`epmd`) Abstract Syntax Tree definitions.
//!
//! Standard: Erlang/OTP EPMD Distribution Protocol (TCP 4369). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Erlang Port Mapper Daemon (`epmd`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EpmdSpec<'a> {
    /// EPMD tag ('110'=NAMES_REQ, '120'=ALIVE2_REQ, '121'=ALIVE2_RESP, '122'=PORT_PLEASE2_REQ, '111'=PORT2_RESP, 'epmd.type'). (`msgtype`, range/enum: `0..=255`).
    pub msgtype: Option<u8>,
    /// Response result code ('epmd.result'). (`result`, range/enum: `0..=255`).
    pub result: Option<u8>,
    /// Erlang node distribution port ('epmd.port_no'). (`portno`, range/enum: `0..=65535`).
    pub portno: Option<u16>,
    /// Node type ('77'=normal, '72'=hidden, 'epmd.node_type'). (`nodetype`, range/enum: `0..=255`).
    pub nodetype: Option<u8>,
    /// Protocol ('0'=TCP/IPv4, 'epmd.protocol'). (`protocol`, range/enum: `0..=255`).
    pub protocol: Option<u8>,
    /// Highest distribution version ('epmd.dist_high'). (`disthigh`, range/enum: `0..=65535`).
    pub disthigh: Option<u16>,
    /// Lowest distribution version ('epmd.dist_low'). (`distlow`, range/enum: `0..=65535`).
    pub distlow: Option<u16>,
    /// Erlang node short name ('epmd.name'). (`nodename`, range/enum: `UTF-8 string`).
    pub nodename: Option<&'a str>,
    /// Node creation counter ('epmd.creation'). (`creation`, range/enum: `0..=65535`).
    pub creation: Option<u16>,
    /// Optional extra node data ('epmd.edata'). (`edata`, range/enum: `bytes`).
    pub edata: Option<Vec<u8>>,
}

impl<'a> EpmdSpec<'a> {
    /// Applies a single parsed `epmd` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("result", FieldVal::U64(v)) => {
                self.result = Some(u8::try_from(*v).map_err(|_| "result out of range")?)
            }
            ("portno", FieldVal::U64(v)) => {
                self.portno = Some(u16::try_from(*v).map_err(|_| "portno out of range")?)
            }
            ("nodetype", FieldVal::U64(v)) => {
                self.nodetype = Some(u8::try_from(*v).map_err(|_| "nodetype out of range")?)
            }
            ("protocol", FieldVal::U64(v)) => {
                self.protocol = Some(u8::try_from(*v).map_err(|_| "protocol out of range")?)
            }
            ("disthigh", FieldVal::U64(v)) => {
                self.disthigh = Some(u16::try_from(*v).map_err(|_| "disthigh out of range")?)
            }
            ("distlow", FieldVal::U64(v)) => {
                self.distlow = Some(u16::try_from(*v).map_err(|_| "distlow out of range")?)
            }
            ("nodename", FieldVal::Str(v)) => self.nodename = Some(*v),
            ("creation", FieldVal::U64(v)) => {
                self.creation = Some(u16::try_from(*v).map_err(|_| "creation out of range")?)
            }
            ("edata", FieldVal::Bytes(v)) => self.edata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
