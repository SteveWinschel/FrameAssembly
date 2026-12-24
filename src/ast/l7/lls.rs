//! ATSC 3.0 Low Level Signalling (`lls`) Abstract Syntax Tree definitions.
//!
//! Standard: ATSC A/331. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// ATSC 3.0 Low Level Signalling (`lls`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LlsSpec<'a> {
    /// Table ID 1 (Service List Table) (`slt`, range/enum: `bool`).
    pub slt: bool,
    /// Table ID 2 (Rating Region Table) (`rrt`, range/enum: `bool`).
    pub rrt: bool,
    /// Table ID 3 (SystemTime) (`systime`, range/enum: `bool`).
    pub systime: bool,
    /// Table ID 4 (Advanced Emergency Alert Table) (`aeat`, range/enum: `bool`).
    pub aeat: bool,
    /// Table ID 5 (OnscreenMessageNotification) (`onscreen`, range/enum: `bool`).
    pub onscreen: bool,
    /// LLS table ID (`tableid`, range/enum: `1..255`).
    pub tableid: Option<u8>,
    /// LLS group ID (`groupid`, range/enum: `0..255`).
    pub groupid: Option<u8>,
    /// group_count_minus1 field (`groupcount`, range/enum: `0..255`).
    pub groupcount: Option<u8>,
    /// LLS table version (`tablever`, range/enum: `0..255`).
    pub tablever: Option<u8>,
    /// Uncompressed XML body (auto gzip-compressed on wire) (`xmlbody`, range/enum: `XML`).
    pub xmlbody: Option<&'a str>,
}

impl<'a> LlsSpec<'a> {
    /// Applies a single parsed `lls` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("slt", FieldVal::Flag) => self.slt = true,
            ("rrt", FieldVal::Flag) => self.rrt = true,
            ("systime", FieldVal::Flag) => self.systime = true,
            ("aeat", FieldVal::Flag) => self.aeat = true,
            ("onscreen", FieldVal::Flag) => self.onscreen = true,
            ("tableid", FieldVal::U64(v)) => {
                self.tableid = Some(u8::try_from(*v).map_err(|_| "tableid out of range")?)
            }
            ("groupid", FieldVal::U64(v)) => {
                self.groupid = Some(u8::try_from(*v).map_err(|_| "groupid out of range")?)
            }
            ("groupcount", FieldVal::U64(v)) => {
                self.groupcount = Some(u8::try_from(*v).map_err(|_| "groupcount out of range")?)
            }
            ("tablever", FieldVal::U64(v)) => {
                self.tablever = Some(u8::try_from(*v).map_err(|_| "tablever out of range")?)
            }
            ("xmlbody", FieldVal::Str(v)) => self.xmlbody = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
