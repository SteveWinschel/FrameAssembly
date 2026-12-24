//! Cisco GED-125 Protocol (`ged125`) Abstract Syntax Tree definitions.
//!
//! Standard: Cisco ICM GED-125 VRU/PG Interface Specification. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Cisco GED-125 Protocol (`ged125`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ged125Spec {
    /// GED-125 Message value (5=HEARTBEAT_REQ, 6=HEARTBEAT_CONF, ...) (`msgval`, range/enum: `0..4294967295`).
    pub msgval: Option<u32>,
    /// Transaction invoke ID (`invokeid`, range/enum: `0..4294967295`).
    pub invokeid: Option<u32>,
    /// Call dialogue identifier (`dialogueid`, range/enum: `0..4294967295`).
    pub dialogueid: Option<u32>,
    /// Sender sequence number (`sendseqno`, range/enum: `0..4294967295`).
    pub sendseqno: Option<u32>,
    /// Operation status code (`status`, range/enum: `0..4294967295`).
    pub status: Option<u32>,
    /// Interface version number (`version`, range/enum: `0..4294967295`).
    pub version: Option<u32>,
    /// Idle timeout in ms (`idletimeout`, range/enum: `0..4294967295`).
    pub idletimeout: Option<u32>,
    /// Disconnect/failure cause code (`causecode`, range/enum: `0..4294967295`).
    pub causecode: Option<u32>,
    /// VRU service identifier (`serviceid`, range/enum: `0..4294967295`).
    pub serviceid: Option<u32>,
    /// Call identifier (`callid`, range/enum: `0..4294967295`).
    pub callid: Option<u32>,
}

impl<'a> Ged125Spec {
    /// Applies a single parsed `ged125` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgval", FieldVal::U64(v)) => {
                self.msgval = Some(u32::try_from(*v).map_err(|_| "msgval out of range")?);
            }
            ("invokeid", FieldVal::U64(v)) => {
                self.invokeid = Some(u32::try_from(*v).map_err(|_| "invokeid out of range")?);
            }
            ("dialogueid", FieldVal::U64(v)) => {
                self.dialogueid = Some(u32::try_from(*v).map_err(|_| "dialogueid out of range")?);
            }
            ("sendseqno", FieldVal::U64(v)) => {
                self.sendseqno = Some(u32::try_from(*v).map_err(|_| "sendseqno out of range")?);
            }
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u32::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u32::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("idletimeout", FieldVal::U64(v)) => {
                self.idletimeout = Some(u32::try_from(*v).map_err(|_| "idletimeout out of range")?);
            }
            ("causecode", FieldVal::U64(v)) => {
                self.causecode = Some(u32::try_from(*v).map_err(|_| "causecode out of range")?);
            }
            ("serviceid", FieldVal::U64(v)) => {
                self.serviceid = Some(u32::try_from(*v).map_err(|_| "serviceid out of range")?);
            }
            ("callid", FieldVal::U64(v)) => {
                self.callid = Some(u32::try_from(*v).map_err(|_| "callid out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
