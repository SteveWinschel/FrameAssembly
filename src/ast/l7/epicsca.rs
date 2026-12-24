//! EPICS Channel Access (CA) (`epicsca`) Abstract Syntax Tree definitions.
//!
//! Standard: EPICS CA Protocol Specification v4.13 (<https://epics.anl.gov/base/R3-16/0-docs/CAproto/index.html>). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// EPICS Channel Access (CA) (`epicsca`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EpicscaSpec {
    /// CA command ID (0=VERSION, 6=SEARCH, 15=READ_NOTIFY, 23=ECHO) (`cmd`, range/enum: `0..=27`).
    pub cmd: Option<u16>,
    /// Payload byte length (`paylen`, range/enum: `0..=65535`).
    pub paylen: Option<u16>,
    /// DBR data type / priority (`datatype`, range/enum: `0..=38`).
    pub datatype: Option<u16>,
    /// Element count / CA minor version (13) (`datacount`, range/enum: `0..=65535`).
    pub datacount: Option<u16>,
    /// Parameter 1 (sid/ip) (`param1`, range/enum: `0..2^32-1`).
    pub param1: Option<u32>,
    /// Parameter 2 (ioid/cid) (`param2`, range/enum: `0..2^32-1`).
    pub param2: Option<u32>,
    /// PV name or DBR payload (`body`, range/enum: `0..4096 bytes`).
    pub body: Option<Vec<u8>>,
}

impl<'a> EpicscaSpec {
    /// Applies a single parsed `epicsca` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("cmd", FieldVal::U64(v)) => {
                self.cmd = Some(u16::try_from(*v).map_err(|_| "cmd out of range")?);
            }
            ("paylen", FieldVal::U64(v)) => {
                self.paylen = Some(u16::try_from(*v).map_err(|_| "paylen out of range")?);
            }
            ("datatype", FieldVal::U64(v)) => {
                self.datatype = Some(u16::try_from(*v).map_err(|_| "datatype out of range")?);
            }
            ("datacount", FieldVal::U64(v)) => {
                self.datacount = Some(u16::try_from(*v).map_err(|_| "datacount out of range")?);
            }
            ("param1", FieldVal::U64(v)) => {
                self.param1 = Some(u32::try_from(*v).map_err(|_| "param1 out of range")?);
            }
            ("param2", FieldVal::U64(v)) => {
                self.param2 = Some(u32::try_from(*v).map_err(|_| "param2 out of range")?);
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
