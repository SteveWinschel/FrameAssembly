//! Automatic Multicast Tunneling (AMT) (`amt`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 7450. Layer: `L3` (`L3Udp`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// Automatic Multicast Tunneling (AMT) (`amt`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AmtSpec {
    /// AMT version (0) (`version`, range/enum: `0..15`).
    pub version: Option<u8>,
    /// Message type (1=Disc, 2=Adv, 3=Req, 4=Query, 5=Update, 6=Data, 7=Teardown) (`msgtype`, range/enum: `1..7`).
    pub msgtype: Option<u8>,
    /// Shorthand for Relay Discovery (1) (`discovery`, range/enum: `bool`).
    pub discovery: Option<bool>,
    /// Shorthand for Relay Advertisement (2) (`adv`, range/enum: `bool`).
    pub adv: Option<bool>,
    /// Shorthand for Request (3) (`request`, range/enum: `bool`).
    pub request: Option<bool>,
    /// Shorthand for Membership Query (4) (`query`, range/enum: `bool`).
    pub query: Option<bool>,
    /// Shorthand for Membership Update (5) (`update`, range/enum: `bool`).
    pub update: Option<bool>,
    /// Shorthand for Multicast Data (6) (`data`, range/enum: `bool`).
    pub data: Option<bool>,
    /// Shorthand for Teardown (7) (`teardown`, range/enum: `bool`).
    pub teardown: Option<bool>,
    /// 32-bit anti-spoofing nonce (`nonce`, range/enum: `0..4294967295`).
    pub nonce: Option<u32>,
    /// IPv4/IPv6 request flag (`pflag`, range/enum: `bool`).
    pub pflag: Option<bool>,
    /// Limit flag in Membership Query (`lflag`, range/enum: `bool`).
    pub lflag: Option<bool>,
    /// Relay IP for Advertisement (`relayip`, range/enum: `IPv4`).
    pub relayip: Option<IpAddr>,
}

impl<'a> AmtSpec {
    /// Applies a single parsed `amt` modifier onto this specification.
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
            ("discovery", FieldVal::Bool(v)) => self.discovery = Some(*v),
            ("discovery", FieldVal::Flag) => self.discovery = Some(true),
            ("adv", FieldVal::Bool(v)) => self.adv = Some(*v),
            ("adv", FieldVal::Flag) => self.adv = Some(true),
            ("request", FieldVal::Bool(v)) => self.request = Some(*v),
            ("request", FieldVal::Flag) => self.request = Some(true),
            ("query", FieldVal::Bool(v)) => self.query = Some(*v),
            ("query", FieldVal::Flag) => self.query = Some(true),
            ("update", FieldVal::Bool(v)) => self.update = Some(*v),
            ("update", FieldVal::Flag) => self.update = Some(true),
            ("data", FieldVal::Bool(v)) => self.data = Some(*v),
            ("data", FieldVal::Flag) => self.data = Some(true),
            ("teardown", FieldVal::Bool(v)) => self.teardown = Some(*v),
            ("teardown", FieldVal::Flag) => self.teardown = Some(true),
            ("nonce", FieldVal::U64(v)) => {
                self.nonce = Some(u32::try_from(*v).map_err(|_| "nonce out of range")?)
            }
            ("pflag", FieldVal::Bool(v)) => self.pflag = Some(*v),
            ("pflag", FieldVal::Flag) => self.pflag = Some(true),
            ("lflag", FieldVal::Bool(v)) => self.lflag = Some(*v),
            ("lflag", FieldVal::Flag) => self.lflag = Some(true),
            ("relayip", FieldVal::Ip(v)) => self.relayip = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
