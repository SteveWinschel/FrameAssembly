//! Kerberos Version 4 (`krb4`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1510 / MIT Kerberos v4. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// Kerberos Version 4 (`krb4`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Krb4Spec<'a> {
    /// Msg type 0x02 (KDC Request) (`kdcreq`, range/enum: `bool`).
    pub kdcreq: bool,
    /// Msg type 0x04 (KDC Reply) (`kdcreply`, range/enum: `bool`).
    pub kdcreply: bool,
    /// Msg type 0x06 (AP Request) (`apreq`, range/enum: `bool`).
    pub apreq: bool,
    /// Kerberos version byte (`version`, range/enum: `4..4`).
    pub version: Option<u8>,
    /// Set little-endian bit (0x01) in msg type (`littleendian`, range/enum: `bool`).
    pub littleendian: bool,
    /// Kerberos v4 message type (`msgtype`, range/enum: `0..255`).
    pub msgtype: Option<u8>,
    /// Principal name (`name`, range/enum: `ASCII`).
    pub name: Option<&'a str>,
    /// Principal instance (`instance`, range/enum: `ASCII`).
    pub instance: Option<&'a str>,
    /// Kerberos realm name (`realm`, range/enum: `ASCII`).
    pub realm: Option<&'a str>,
    /// Service principal name (`sname`, range/enum: `ASCII`).
    pub sname: Option<&'a str>,
    /// Service principal instance (`sinstance`, range/enum: `ASCII`).
    pub sinstance: Option<&'a str>,
    /// Requested ticket lifetime (5-min units) (`lifetime`, range/enum: `0..255`).
    pub lifetime: Option<u8>,
}

impl<'a> Krb4Spec<'a> {
    /// Applies a single parsed `krb4` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("kdcreq", FieldVal::Flag) => self.kdcreq = true,
            ("kdcreply", FieldVal::Flag) => self.kdcreply = true,
            ("apreq", FieldVal::Flag) => self.apreq = true,
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("littleendian", FieldVal::Flag) => self.littleendian = true,
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("name", FieldVal::Str(v)) => self.name = Some(*v),
            ("instance", FieldVal::Str(v)) => self.instance = Some(*v),
            ("realm", FieldVal::Str(v)) => self.realm = Some(*v),
            ("sname", FieldVal::Str(v)) => self.sname = Some(*v),
            ("sinstance", FieldVal::Str(v)) => self.sinstance = Some(*v),
            ("lifetime", FieldVal::U64(v)) => {
                self.lifetime = Some(u8::try_from(*v).map_err(|_| "lifetime out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
