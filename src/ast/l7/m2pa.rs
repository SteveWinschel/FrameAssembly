//! MTP2 Peer-to-Peer Adaptation Layer (`m2pa`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 4165. Layer: `L7` (`L7Sctp`).

use crate::ast::field_bag::FieldVal;

/// MTP2 Peer-to-Peer Adaptation Layer (`m2pa`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct M2paSpec {
    /// Message class=11, type=2 (Link Status) (`linkstatus`, range/enum: `bool`).
    pub linkstatus: bool,
    /// Message class=11, type=1 (User Data) (`userdata`, range/enum: `bool`).
    pub userdata: bool,
    /// Link Status state=1 (Alignment) (`alignment`, range/enum: `bool`).
    pub alignment: bool,
    /// Link Status state=2 (Proving Normal) (`provingnormal`, range/enum: `bool`).
    pub provingnormal: bool,
    /// Link Status state=3 (Proving Emergency) (`provingemergency`, range/enum: `bool`).
    pub provingemergency: bool,
    /// Link Status state=4 (Ready) (`ready`, range/enum: `bool`).
    pub ready: bool,
    /// Link Status state=5 (Processor Outage) (`procoutage`, range/enum: `bool`).
    pub procoutage: bool,
    /// Link Status state=6 (Processor Recovered) (`procrecovered`, range/enum: `bool`).
    pub procrecovered: bool,
    /// Link Status state=7 (Busy) (`busy`, range/enum: `bool`).
    pub busy: bool,
    /// Link Status state=9 (Out of Service) (`oos`, range/enum: `bool`).
    pub oos: bool,
    /// M2PA common header version (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// 24-bit Backward Sequence Number (`bsn`, range/enum: `0..16777215`).
    pub bsn: Option<u32>,
    /// 24-bit Forward Sequence Number (`fsn`, range/enum: `0..16777215`).
    pub fsn: Option<u32>,
    /// 2-bit User Data priority field (`priority`, range/enum: `0..3`).
    pub priority: Option<u8>,
    /// Raw 32-bit Link Status state code (`statuscode`, range/enum: `1..9`).
    pub statuscode: Option<u32>,
}

impl<'a> M2paSpec {
    /// Applies a single parsed `m2pa` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("linkstatus", FieldVal::Flag) => self.linkstatus = true,
            ("userdata", FieldVal::Flag) => self.userdata = true,
            ("alignment", FieldVal::Flag) => self.alignment = true,
            ("provingnormal", FieldVal::Flag) => self.provingnormal = true,
            ("provingemergency", FieldVal::Flag) => self.provingemergency = true,
            ("ready", FieldVal::Flag) => self.ready = true,
            ("procoutage", FieldVal::Flag) => self.procoutage = true,
            ("procrecovered", FieldVal::Flag) => self.procrecovered = true,
            ("busy", FieldVal::Flag) => self.busy = true,
            ("oos", FieldVal::Flag) => self.oos = true,
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("bsn", FieldVal::U64(v)) => {
                self.bsn = Some(u32::try_from(*v).map_err(|_| "bsn out of range")?)
            }
            ("fsn", FieldVal::U64(v)) => {
                self.fsn = Some(u32::try_from(*v).map_err(|_| "fsn out of range")?)
            }
            ("priority", FieldVal::U64(v)) => {
                self.priority = Some(u8::try_from(*v).map_err(|_| "priority out of range")?)
            }
            ("statuscode", FieldVal::U64(v)) => {
                self.statuscode = Some(u32::try_from(*v).map_err(|_| "statuscode out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
