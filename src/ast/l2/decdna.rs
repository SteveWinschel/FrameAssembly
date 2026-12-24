//! DECnet Phase IV DNA Routing (`decdna`) Abstract Syntax Tree definitions.
//!
//! Standard: DECnet Phase IV DNA Routing Spec (AA-X435A-TK). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// DECnet Phase IV DNA Routing (`decdna`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DecdnaSpec {
    /// LE DNA message length (`length`, range/enum: `1..65535`).
    pub length: Option<u16>,
    /// Routing message flags (0x0B=L1 Hello, 0x0D=Endnode Hello) (`msgflags`, range/enum: `0..255`).
    pub msgflags: Option<u8>,
    /// DNA Routing version (2 = Phase IV) (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// ECO number (`eco`, range/enum: `0..255`).
    pub eco: Option<u8>,
    /// User ECO number (`usereco`, range/enum: `0..255`).
    pub usereco: Option<u8>,
    /// 6-byte DECnet node ID (`nodeid`, range/enum: `6 bytes`).
    pub nodeid: Option<Vec<u8>>,
    /// Router info flags (`iinfo`, range/enum: `0..255`).
    pub iinfo: Option<u8>,
    /// Max link block size (`blksize`, range/enum: `0..65535`).
    pub blksize: Option<u16>,
    /// Designated router priority (`priority`, range/enum: `0..127`).
    pub priority: Option<u8>,
    /// DECnet area number (`area`, range/enum: `0..63`).
    pub area: Option<u8>,
    /// Hello timer (seconds) (`hellotimer`, range/enum: `0..65535`).
    pub hellotimer: Option<u16>,
    /// Shorthand for L1 Router Hello (0x0B) (`routerhello`, range/enum: `bool`).
    pub routerhello: Option<bool>,
    /// Shorthand for Endnode Hello (0x0D) (`endnodehello`, range/enum: `bool`).
    pub endnodehello: Option<bool>,
}

impl<'a> DecdnaSpec {
    /// Applies a single parsed `decdna` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u16::try_from(*v).map_err(|_| "length out of range")?)
            }
            ("msgflags", FieldVal::U64(v)) => {
                self.msgflags = Some(u8::try_from(*v).map_err(|_| "msgflags out of range")?)
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("eco", FieldVal::U64(v)) => {
                self.eco = Some(u8::try_from(*v).map_err(|_| "eco out of range")?)
            }
            ("usereco", FieldVal::U64(v)) => {
                self.usereco = Some(u8::try_from(*v).map_err(|_| "usereco out of range")?)
            }
            ("nodeid", FieldVal::Bytes(v)) => self.nodeid = Some(v.clone()),
            ("iinfo", FieldVal::U64(v)) => {
                self.iinfo = Some(u8::try_from(*v).map_err(|_| "iinfo out of range")?)
            }
            ("blksize", FieldVal::U64(v)) => {
                self.blksize = Some(u16::try_from(*v).map_err(|_| "blksize out of range")?)
            }
            ("priority", FieldVal::U64(v)) => {
                self.priority = Some(u8::try_from(*v).map_err(|_| "priority out of range")?)
            }
            ("area", FieldVal::U64(v)) => {
                self.area = Some(u8::try_from(*v).map_err(|_| "area out of range")?)
            }
            ("hellotimer", FieldVal::U64(v)) => {
                self.hellotimer = Some(u16::try_from(*v).map_err(|_| "hellotimer out of range")?)
            }
            ("routerhello", FieldVal::Bool(v)) => self.routerhello = Some(*v),
            ("routerhello", FieldVal::Flag) => self.routerhello = Some(true),
            ("endnodehello", FieldVal::Bool(v)) => self.endnodehello = Some(*v),
            ("endnodehello", FieldVal::Flag) => self.endnodehello = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
