//! RSerPool Component Status Protocol (`compstatus`) Abstract Syntax Tree definitions.
//!
//! Standard: RSerPool / RSPLIB Component Status Protocol (UDP 2960). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// RSerPool Component Status Protocol (`compstatus`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CompstatusSpec<'a> {
    /// CSP message type (1=Report) (`msgtype`, range/enum: `1..2`).
    pub msgtype: Option<u8>,
    /// CSP flags (bit 0=final) (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// Total CSP message length (`length`, range/enum: `288..1460`).
    pub length: Option<u16>,
    /// CSP version word (`version`, range/enum: `0..4294967295`).
    pub version: Option<u32>,
    /// 64-bit component sender ID (`senderid`, range/enum: `0..18446744073709551615`).
    pub senderid: Option<u64>,
    /// Sender timestamp (us) (`senderts`, range/enum: `0..18446744073709551615`).
    pub senderts: Option<u64>,
    /// Report interval (us) (`interval`, range/enum: `0..18446744073709551615`).
    pub interval: Option<u64>,
    /// Component location string (`location`, range/enum: `0..128B`).
    pub location: Option<&'a str>,
    /// Component status string (`status`, range/enum: `0..128B`).
    pub status: Option<&'a str>,
    /// Component workload metric (`workload`, range/enum: `0..65535`).
    pub workload: Option<u16>,
    /// Active association count (`assoccount`, range/enum: `0..65535`).
    pub assoccount: Option<u16>,
}

impl<'a> CompstatusSpec<'a> {
    /// Applies a single parsed `compstatus` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u16::try_from(*v).map_err(|_| "length out of range")?);
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u32::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("senderid", FieldVal::U64(v)) => self.senderid = Some(*v),
            ("senderts", FieldVal::U64(v)) => self.senderts = Some(*v),
            ("interval", FieldVal::U64(v)) => self.interval = Some(*v),
            ("location", FieldVal::Str(v)) => self.location = Some(*v),
            ("status", FieldVal::Str(v)) => self.status = Some(*v),
            ("workload", FieldVal::U64(v)) => {
                self.workload = Some(u16::try_from(*v).map_err(|_| "workload out of range")?);
            }
            ("assoccount", FieldVal::U64(v)) => {
                self.assoccount = Some(u16::try_from(*v).map_err(|_| "assoccount out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
