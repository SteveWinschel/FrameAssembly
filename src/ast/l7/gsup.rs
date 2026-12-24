//! Osmocom GSUP (`gsup`) Abstract Syntax Tree definitions.
//!
//! Standard: Osmocom GSUP Specification (TCP 4222 over IPA osmo-proto 0x05). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Osmocom GSUP (`gsup`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GsupSpec<'a> {
    /// GSUP message type (e.g., 0x04 UpdateLocationReq, 0x08 SendAuthInfoReq) (`msgtype`, range/enum: `0..255`).
    pub msgtype: Option<u8>,
    /// Optional TBCD-encoded IMSI IE (0x01) (`imsi`, range/enum: `0..16 digits`).
    pub imsi: Option<&'a str>,
    /// GMM/MM cause IE (0x02) (`cause`, range/enum: `0..255`).
    pub cause: Option<u8>,
    /// CN Domain Indicator IE (0x28: 1=PS, 2=CS) (`cndomain`, range/enum: `0..2`).
    pub cndomain: Option<u8>,
    /// Optional 4-byte session ID IE (0x30) (`sessionid`, range/enum: `0..4294967295`).
    pub sessionid: Option<u32>,
    /// Optional session state IE (0x31) (`sessionstate`, range/enum: `0..4`).
    pub sessionstate: Option<u8>,
    /// Optional message class IE (0x0A) (`msgclass`, range/enum: `0..5`).
    pub msgclass: Option<u8>,
    /// Optional source entity name IE (0x60) (`sourcename`, range/enum: `0..64 bytes`).
    pub sourcename: Option<&'a str>,
    /// Optional destination entity name IE (0x61) (`destname`, range/enum: `0..64 bytes`).
    pub destname: Option<&'a str>,
    /// Current RAT Type IE (0x32) (`rat`, range/enum: `0..255`).
    pub rat: Option<u8>,
}

impl<'a> GsupSpec<'a> {
    /// Applies a single parsed `gsup` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("imsi", FieldVal::Str(v)) => self.imsi = Some(*v),
            ("cause", FieldVal::U64(v)) => {
                self.cause = Some(u8::try_from(*v).map_err(|_| "cause out of range")?);
            }
            ("cndomain", FieldVal::U64(v)) => {
                self.cndomain = Some(u8::try_from(*v).map_err(|_| "cndomain out of range")?);
            }
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u32::try_from(*v).map_err(|_| "sessionid out of range")?);
            }
            ("sessionstate", FieldVal::U64(v)) => {
                self.sessionstate =
                    Some(u8::try_from(*v).map_err(|_| "sessionstate out of range")?);
            }
            ("msgclass", FieldVal::U64(v)) => {
                self.msgclass = Some(u8::try_from(*v).map_err(|_| "msgclass out of range")?);
            }
            ("sourcename", FieldVal::Str(v)) => self.sourcename = Some(*v),
            ("destname", FieldVal::Str(v)) => self.destname = Some(*v),
            ("rat", FieldVal::U64(v)) => {
                self.rat = Some(u8::try_from(*v).map_err(|_| "rat out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
