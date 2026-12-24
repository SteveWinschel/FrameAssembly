//! SAP Diag Protocol (SAP GUI) (`sapdiag`) Abstract Syntax Tree definitions.
//!
//! Standard: SAP Diag / Dispatcher Protocol (SAP NetWeaver). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// SAP Diag Protocol (SAP GUI) (`sapdiag`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SapdiagSpec {
    /// Diag header mode byte (`mode`, range/enum: `0..=255`).
    pub mode: Option<u8>,
    /// Diag communication flag bitmask (`comflag`, range/enum: `0..=255`).
    pub comflag: Option<u8>,
    /// Diag mode status byte (`modestat`, range/enum: `0..=255`).
    pub modestat: Option<u8>,
    /// Diag error number (`errno`, range/enum: `0..=255`).
    pub errno: Option<u8>,
    /// Diag message type (`msgtype`, range/enum: `0..=255`).
    pub msgtype: Option<u8>,
    /// Diag message info flags (`msginfo`, range/enum: `0..=255`).
    pub msginfo: Option<u8>,
    /// Diag message return code (`msgrc`, range/enum: `0..=255`).
    pub msgrc: Option<u8>,
    /// Diag compression flag (0=uncompressed, 1=compressed) (`compress`, range/enum: `0..=1`).
    pub compress: Option<u8>,
    /// Outer SAP NI 4-byte length prefix (auto-computed if omitted) (`nilength`, range/enum: `8..=65535`).
    pub nilength: Option<u32>,
    /// Include optional 200-byte SAP Dispatcher header before Diag header (`dpheader`, range/enum: `true|false`).
    pub dpheader: Option<bool>,
    /// Optional STEP item ID (`stepid`, range/enum: `0..=255`).
    pub stepid: Option<u8>,
    /// Raw Diag item stream appended after 8-byte header (`usercmd`, range/enum: `0..1024 bytes hex`).
    pub usercmd: Option<Vec<u8>>,
}

impl<'a> SapdiagSpec {
    /// Applies a single parsed `sapdiag` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("mode", FieldVal::U64(v)) => {
                self.mode = Some(u8::try_from(*v).map_err(|_| "mode out of range")?)
            }
            ("comflag", FieldVal::U64(v)) => {
                self.comflag = Some(u8::try_from(*v).map_err(|_| "comflag out of range")?)
            }
            ("modestat", FieldVal::U64(v)) => {
                self.modestat = Some(u8::try_from(*v).map_err(|_| "modestat out of range")?)
            }
            ("errno", FieldVal::U64(v)) => {
                self.errno = Some(u8::try_from(*v).map_err(|_| "errno out of range")?)
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("msginfo", FieldVal::U64(v)) => {
                self.msginfo = Some(u8::try_from(*v).map_err(|_| "msginfo out of range")?)
            }
            ("msgrc", FieldVal::U64(v)) => {
                self.msgrc = Some(u8::try_from(*v).map_err(|_| "msgrc out of range")?)
            }
            ("compress", FieldVal::U64(v)) => {
                self.compress = Some(u8::try_from(*v).map_err(|_| "compress out of range")?)
            }
            ("nilength", FieldVal::U64(v)) => {
                self.nilength = Some(u32::try_from(*v).map_err(|_| "nilength out of range")?)
            }
            ("dpheader", FieldVal::Bool(v)) => self.dpheader = Some(*v),
            ("dpheader", FieldVal::Flag) => self.dpheader = Some(true),
            ("stepid", FieldVal::U64(v)) => {
                self.stepid = Some(u8::try_from(*v).map_err(|_| "stepid out of range")?)
            }
            ("usercmd", FieldVal::Bytes(v)) => self.usercmd = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
