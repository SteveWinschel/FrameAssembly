//! Kerberized Internet Negotiation of Key (`kink`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 4430. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// Kerberized Internet Negotiation of Key (`kink`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KinkSpec {
    /// Type 1 (CREATE) (`create`, range/enum: `bool`).
    pub create: bool,
    /// Type 2 (DELETE) (`delete`, range/enum: `bool`).
    pub delete: bool,
    /// Type 3 (REPLY) (`reply`, range/enum: `bool`).
    pub reply: bool,
    /// Type 4 (GETTGT) (`getsym`, range/enum: `bool`).
    pub getsym: bool,
    /// Type 5 (ACK) (`ackmsg`, range/enum: `bool`).
    pub ackmsg: bool,
    /// Type 6 (STATUS) (`status`, range/enum: `bool`).
    pub status: bool,
    /// KINK message type (`msgtype`, range/enum: `1..6`).
    pub msgtype: Option<u8>,
    /// Major version nibble (`version`, range/enum: `0..15`).
    pub version: Option<u8>,
    /// Domain of Interpretation (1=IPsec) (`doi`, range/enum: `0..4294967295`).
    pub doi: Option<u32>,
    /// Transaction ID (`xid`, range/enum: `0..4294967295`).
    pub xid: Option<u32>,
    /// Next payload type (0=KINK_DONE) (`nextpayload`, range/enum: `0..255`).
    pub nextpayload: Option<u8>,
    /// Set A (Ack Request) bit (`ackreq`, range/enum: `bool`).
    pub ackreq: bool,
}

impl<'a> KinkSpec {
    /// Applies a single parsed `kink` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("create", FieldVal::Flag) => self.create = true,
            ("delete", FieldVal::Flag) => self.delete = true,
            ("reply", FieldVal::Flag) => self.reply = true,
            ("getsym", FieldVal::Flag) => self.getsym = true,
            ("ackmsg", FieldVal::Flag) => self.ackmsg = true,
            ("status", FieldVal::Flag) => self.status = true,
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("doi", FieldVal::U64(v)) => {
                self.doi = Some(u32::try_from(*v).map_err(|_| "doi out of range")?)
            }
            ("xid", FieldVal::U64(v)) => {
                self.xid = Some(u32::try_from(*v).map_err(|_| "xid out of range")?)
            }
            ("nextpayload", FieldVal::U64(v)) => {
                self.nextpayload = Some(u8::try_from(*v).map_err(|_| "nextpayload out of range")?)
            }
            ("ackreq", FieldVal::Flag) => self.ackreq = true,
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
