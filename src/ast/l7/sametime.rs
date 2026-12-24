//! Lotus / HCL Sametime Protocol (`sametime`) Abstract Syntax Tree definitions.
//!
//! Standard: IBM/HCL Sametime VP Messaging Protocol (IANA TCP 1533). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Lotus / HCL Sametime Protocol (`sametime`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SametimeSpec<'a> {
    /// Message length excluding 4-byte prefix (`stlen`, range/enum: `12..65535`).
    pub stlen: Option<u32>,
    /// Sametime message type (0x0000=HANDSHAKE, 0x0001=LOGIN, 0x0004=CHANNEL_CREATE) (`sttype`, range/enum: `0..0x8009`).
    pub sttype: Option<u16>,
    /// Message options bitmask (0x8000=encrypted) (`stoptions`, range/enum: `0..65535`).
    pub stoptions: Option<u16>,
    /// Logical channel ID (`channelid`, range/enum: `0..4294967295`).
    pub channelid: Option<u32>,
    /// Protocol major version (HANDSHAKE) (`majorver`, range/enum: `0..65535`).
    pub majorver: Option<u16>,
    /// Protocol minor version (HANDSHAKE) (`minorver`, range/enum: `0..65535`).
    pub minorver: Option<u16>,
    /// Server application ID (`srvapp`, range/enum: `0..4294967295`).
    pub srvapp: Option<u32>,
    /// Target Sametime service ID (`serviceid`, range/enum: `0..4294967295`).
    pub serviceid: Option<u32>,
    /// Client login type identifier (`logintype`, range/enum: `0..65535`).
    pub logintype: Option<u16>,
    /// User DN/ID string (`userid`, range/enum: `utf8`).
    pub userid: Option<&'a str>,
    /// Password/token string (`password`, range/enum: `utf8`).
    pub password: Option<&'a str>,
    /// Trailing message body bytes (`bodyhex`, range/enum: `bytes`).
    pub bodyhex: Option<Vec<u8>>,
}

impl<'a> SametimeSpec<'a> {
    /// Applies a single parsed `sametime` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("stlen", FieldVal::U64(v)) => {
                self.stlen = Some(u32::try_from(*v).map_err(|_| "stlen out of range")?)
            }
            ("sttype", FieldVal::U64(v)) => {
                self.sttype = Some(u16::try_from(*v).map_err(|_| "sttype out of range")?)
            }
            ("stoptions", FieldVal::U64(v)) => {
                self.stoptions = Some(u16::try_from(*v).map_err(|_| "stoptions out of range")?)
            }
            ("channelid", FieldVal::U64(v)) => {
                self.channelid = Some(u32::try_from(*v).map_err(|_| "channelid out of range")?)
            }
            ("majorver", FieldVal::U64(v)) => {
                self.majorver = Some(u16::try_from(*v).map_err(|_| "majorver out of range")?)
            }
            ("minorver", FieldVal::U64(v)) => {
                self.minorver = Some(u16::try_from(*v).map_err(|_| "minorver out of range")?)
            }
            ("srvapp", FieldVal::U64(v)) => {
                self.srvapp = Some(u32::try_from(*v).map_err(|_| "srvapp out of range")?)
            }
            ("serviceid", FieldVal::U64(v)) => {
                self.serviceid = Some(u32::try_from(*v).map_err(|_| "serviceid out of range")?)
            }
            ("logintype", FieldVal::U64(v)) => {
                self.logintype = Some(u16::try_from(*v).map_err(|_| "logintype out of range")?)
            }
            ("userid", FieldVal::Str(v)) => self.userid = Some(*v),
            ("password", FieldVal::Str(v)) => self.password = Some(*v),
            ("bodyhex", FieldVal::Bytes(v)) => self.bodyhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
