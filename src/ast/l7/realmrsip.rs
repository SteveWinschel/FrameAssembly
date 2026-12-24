//! Realm Specific IP Protocol (`realmrsip`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 3102 / RFC 3103. Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Realm Specific IP Protocol (`realmrsip`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RealmrsipSpec {
    /// RSIP version octet (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// Message Type (1=ERROR, 2=REGISTER_REQ, etc.) (`msgtype`, range/enum: `0..255`).
    pub msgtype: Option<u8>,
    /// Register Request message (`regreq`, range/enum: `bool`).
    pub regreq: bool,
    /// Register Response message (`regresp`, range/enum: `bool`).
    pub regresp: bool,
    /// De-Register Request message (`deregreq`, range/enum: `bool`).
    pub deregreq: bool,
    /// Assign Request (RSAP-IP) message (`assignreq`, range/enum: `bool`).
    pub assignreq: bool,
    /// Free Request message (`freereq`, range/enum: `bool`).
    pub freereq: bool,
    /// Extend Request message (`extendreq`, range/enum: `bool`).
    pub extendreq: bool,
    /// Optional Client-ID parameter (`clientid`, range/enum: `0..4294967295`).
    pub clientid: Option<u32>,
    /// Optional TLV parameters (`params`, range/enum: `hex bytes`).
    pub params: Option<Vec<u8>>,
}

impl<'a> RealmrsipSpec {
    /// Applies a single parsed `realmrsip` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("regreq", FieldVal::Flag) => self.regreq = true,
            ("regresp", FieldVal::Flag) => self.regresp = true,
            ("deregreq", FieldVal::Flag) => self.deregreq = true,
            ("assignreq", FieldVal::Flag) => self.assignreq = true,
            ("freereq", FieldVal::Flag) => self.freereq = true,
            ("extendreq", FieldVal::Flag) => self.extendreq = true,
            ("clientid", FieldVal::U64(v)) => {
                self.clientid = Some(u32::try_from(*v).map_err(|_| "clientid out of range")?)
            }
            ("params", FieldVal::Bytes(v)) => self.params = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
