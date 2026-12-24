//! TPM 2.0 Command/Response Protocol (`tpm`) Abstract Syntax Tree definitions.
//!
//! Standard: TCG TPM 2.0 Library Specification Part 3 (TCP 2321-2322). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// TPM 2.0 Command/Response Protocol (`tpm`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TpmSpec {
    /// TPM_ST structure tag (0x8001=NO_SESSIONS, 0x8002=SESSIONS) (`tag`, range/enum: `0x8001|0x8002|0x00C4`).
    pub tag: Option<u16>,
    /// Total command/response byte length (auto-computed if omitted) (`paramsize`, range/enum: `10..=65536`).
    pub paramsize: Option<u32>,
    /// TPM_CC command code (0x144=Startup, 0x17B=GetRandom, 0x17A=GetCapability, 0x143=SelfTest) or TPM_RC response code (`cmdcode`, range/enum: `0x00000000..=0xFFFFFFFF`).
    pub cmdcode: Option<u32>,
    /// TPM_SU startup type (0=CLEAR, 1=STATE) for Startup command (`startup`, range/enum: `0..=1`).
    pub startup: Option<u16>,
    /// Requested random bytes count for GetRandom (`bytesreq`, range/enum: `0..=64`).
    pub bytesreq: Option<u16>,
    /// Capability area for GetCapability (`cap`, range/enum: `0..=255`).
    pub cap: Option<u32>,
    /// Property code for GetCapability (`prop`, range/enum: `0..=65535`).
    pub prop: Option<u32>,
    /// Property count for GetCapability (`propcount`, range/enum: `0..=255`).
    pub propcount: Option<u32>,
    /// Interpret cmdcode as TPM_RC response code (`response`, range/enum: `true|false`).
    pub response: Option<bool>,
    /// Optional raw command/response parameter bytes (`bodyhex`, range/enum: `0..1024 bytes hex`).
    pub bodyhex: Option<Vec<u8>>,
}

impl<'a> TpmSpec {
    /// Applies a single parsed `tpm` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("tag", FieldVal::U64(v)) => {
                self.tag = Some(u16::try_from(*v).map_err(|_| "tag out of range")?)
            }
            ("paramsize", FieldVal::U64(v)) => {
                self.paramsize = Some(u32::try_from(*v).map_err(|_| "paramsize out of range")?)
            }
            ("cmdcode", FieldVal::U64(v)) => {
                self.cmdcode = Some(u32::try_from(*v).map_err(|_| "cmdcode out of range")?)
            }
            ("startup", FieldVal::U64(v)) => {
                self.startup = Some(u16::try_from(*v).map_err(|_| "startup out of range")?)
            }
            ("bytesreq", FieldVal::U64(v)) => {
                self.bytesreq = Some(u16::try_from(*v).map_err(|_| "bytesreq out of range")?)
            }
            ("cap", FieldVal::U64(v)) => {
                self.cap = Some(u32::try_from(*v).map_err(|_| "cap out of range")?)
            }
            ("prop", FieldVal::U64(v)) => {
                self.prop = Some(u32::try_from(*v).map_err(|_| "prop out of range")?)
            }
            ("propcount", FieldVal::U64(v)) => {
                self.propcount = Some(u32::try_from(*v).map_err(|_| "propcount out of range")?)
            }
            ("response", FieldVal::Bool(v)) => self.response = Some(*v),
            ("response", FieldVal::Flag) => self.response = Some(true),
            ("bodyhex", FieldVal::Bytes(v)) => self.bodyhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
