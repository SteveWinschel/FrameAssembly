//! Canon BJNP Printing/Scanning Protocol (`bjnp`) Abstract Syntax Tree definitions.
//!
//! Standard: Canon BJNP Protocol (UDP 8611-8614). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Canon BJNP Printing/Scanning Protocol (`bjnp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BjnpSpec<'a> {
    /// 4-byte ASCII signature (`magic`, range/enum: `BJNP|MFNP`).
    pub magic: Option<&'a str>,
    /// Device type (1=Printer, 2=Scanner) (`devtype`, range/enum: `1..2`).
    pub devtype: Option<u8>,
    /// Command code (1=Discover, 2=JobDetails, 32=Status) (`cmdcode`, range/enum: `0..255`).
    pub cmdcode: Option<u8>,
    /// Shorthand for Discover (1) (`discover`, range/enum: `bool`).
    pub discover: Option<bool>,
    /// Shorthand for Print Job (`printjob`, range/enum: `bool`).
    pub printjob: Option<bool>,
    /// Shorthand for Status (32) (`getstatus`, range/enum: `bool`).
    pub getstatus: Option<bool>,
    /// Set response bit (0x80) on devtype (`response`, range/enum: `bool`).
    pub response: Option<bool>,
    /// Sequence number (`seqno`, range/enum: `0..65535`).
    pub seqno: Option<u16>,
    /// Session ID (`sessionid`, range/enum: `0..65535`).
    pub sessionid: Option<u16>,
    /// Payload length (`paylen`, range/enum: `0..4294967295`).
    pub paylen: Option<u32>,
    /// Optional command payload bytes (`body`, range/enum: `hex`).
    pub body: Option<Vec<u8>>,
}

impl<'a> BjnpSpec<'a> {
    /// Applies a single parsed `bjnp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("magic", FieldVal::Str(v)) => self.magic = Some(*v),
            ("devtype", FieldVal::U64(v)) => {
                self.devtype = Some(u8::try_from(*v).map_err(|_| "devtype out of range")?)
            }
            ("cmdcode", FieldVal::U64(v)) => {
                self.cmdcode = Some(u8::try_from(*v).map_err(|_| "cmdcode out of range")?)
            }
            ("discover", FieldVal::Bool(v)) => self.discover = Some(*v),
            ("discover", FieldVal::Flag) => self.discover = Some(true),
            ("printjob", FieldVal::Bool(v)) => self.printjob = Some(*v),
            ("printjob", FieldVal::Flag) => self.printjob = Some(true),
            ("getstatus", FieldVal::Bool(v)) => self.getstatus = Some(*v),
            ("getstatus", FieldVal::Flag) => self.getstatus = Some(true),
            ("response", FieldVal::Bool(v)) => self.response = Some(*v),
            ("response", FieldVal::Flag) => self.response = Some(true),
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u16::try_from(*v).map_err(|_| "seqno out of range")?)
            }
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u16::try_from(*v).map_err(|_| "sessionid out of range")?)
            }
            ("paylen", FieldVal::U64(v)) => {
                self.paylen = Some(u32::try_from(*v).map_err(|_| "paylen out of range")?)
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
