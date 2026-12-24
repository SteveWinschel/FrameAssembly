//! IBM Remote Program Load (RPL) (`ibmrpl`) Abstract Syntax Tree definitions.
//!
//! Standard: IBM RPL Specification (LLC DSAP/SSAP 0xFC). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// IBM Remote Program Load (RPL) (`ibmrpl`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IbmrplSpec {
    /// RPL frame length (`length`, range/enum: `4..1492`).
    pub length: Option<u16>,
    /// RPL command (1=FIND, 2=FOUND, 4=SEND_FILE, 8=FILE_DATA) (`cmd`, range/enum: `1..65535`).
    pub cmd: Option<u16>,
    /// Shorthand for cmd=1 (`find`, range/enum: `bool`).
    pub find: Option<bool>,
    /// Shorthand for cmd=2 (`found`, range/enum: `bool`).
    pub found: Option<bool>,
    /// Shorthand for cmd=4 (`sendfile`, range/enum: `bool`).
    pub sendfile: Option<bool>,
    /// Shorthand for cmd=8 (`filedata`, range/enum: `bool`).
    pub filedata: Option<bool>,
    /// Request correlator (`correlator`, range/enum: `0..4294967295`).
    pub correlator: Option<u32>,
    /// Response correlator (`respcorrelator`, range/enum: `0..4294967295`).
    pub respcorrelator: Option<u32>,
    /// Max frame length (`maxframe`, range/enum: `64..1500`).
    pub maxframe: Option<u16>,
    /// Connection class (`connclass`, range/enum: `0..65535`).
    pub connclass: Option<u16>,
}

impl<'a> IbmrplSpec {
    /// Applies a single parsed `ibmrpl` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u16::try_from(*v).map_err(|_| "length out of range")?)
            }
            ("cmd", FieldVal::U64(v)) => {
                self.cmd = Some(u16::try_from(*v).map_err(|_| "cmd out of range")?)
            }
            ("find", FieldVal::Bool(v)) => self.find = Some(*v),
            ("find", FieldVal::Flag) => self.find = Some(true),
            ("found", FieldVal::Bool(v)) => self.found = Some(*v),
            ("found", FieldVal::Flag) => self.found = Some(true),
            ("sendfile", FieldVal::Bool(v)) => self.sendfile = Some(*v),
            ("sendfile", FieldVal::Flag) => self.sendfile = Some(true),
            ("filedata", FieldVal::Bool(v)) => self.filedata = Some(*v),
            ("filedata", FieldVal::Flag) => self.filedata = Some(true),
            ("correlator", FieldVal::U64(v)) => {
                self.correlator = Some(u32::try_from(*v).map_err(|_| "correlator out of range")?)
            }
            ("respcorrelator", FieldVal::U64(v)) => {
                self.respcorrelator =
                    Some(u32::try_from(*v).map_err(|_| "respcorrelator out of range")?)
            }
            ("maxframe", FieldVal::U64(v)) => {
                self.maxframe = Some(u16::try_from(*v).map_err(|_| "maxframe out of range")?)
            }
            ("connclass", FieldVal::U64(v)) => {
                self.connclass = Some(u16::try_from(*v).map_err(|_| "connclass out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
