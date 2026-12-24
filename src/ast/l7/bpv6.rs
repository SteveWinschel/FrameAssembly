//! DTN Bundle Protocol v6 (`bpv6`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 5050 / CCSDS 734.2-B. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// DTN Bundle Protocol v6 (`bpv6`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Bpv6Spec<'a> {
    /// Primary bundle processing control flags (SDNV) (`procflags`, range/enum: `0..=127`).
    pub procflags: Option<u8>,
    /// Bundle is a fragment flag (`fragment`, range/enum: `true|false`).
    pub fragment: Option<bool>,
    /// Administrative record flag (`admin`, range/enum: `true|false`).
    pub admin: Option<bool>,
    /// Do not fragment flag (`dontfrag`, range/enum: `true|false`).
    pub dontfrag: Option<bool>,
    /// Request custody transfer flag (`custody`, range/enum: `true|false`).
    pub custody: Option<bool>,
    /// Destination is singleton flag (`singleton`, range/enum: `true|false`).
    pub singleton: Option<bool>,
    /// Class-of-service priority (`priority`, range/enum: `bulk|normal|expedited`).
    pub priority: Option<&'a str>,
    /// Creation timestamp seconds since 2000-01-01 (`timestamp`, range/enum: `0..=4294967295`).
    pub timestamp: Option<u32>,
    /// Creation timestamp sequence number (`seqno`, range/enum: `0..=4294967295`).
    pub seqno: Option<u32>,
    /// Bundle lifetime in seconds (`lifetime`, range/enum: `0..=4294967295`).
    pub lifetime: Option<u32>,
    /// Bundle dictionary scheme/SSP string (`dict`, range/enum: `1..=64 ASCII`).
    pub dict: Option<&'a str>,
    /// Payload block body text (`data`, range/enum: `0..=512 UTF-8`).
    pub data: Option<&'a str>,
    /// Payload block raw bytes (`hexdata`, range/enum: `0..=512 bytes`).
    pub hexdata: Option<Vec<u8>>,
}

impl<'a> Bpv6Spec<'a> {
    /// Applies a single parsed `bpv6` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("procflags", FieldVal::U64(v)) => {
                self.procflags = Some(u8::try_from(*v).map_err(|_| "procflags out of range")?)
            }
            ("fragment", FieldVal::Bool(v)) => self.fragment = Some(*v),
            ("fragment", FieldVal::Flag) => self.fragment = Some(true),
            ("admin", FieldVal::Bool(v)) => self.admin = Some(*v),
            ("admin", FieldVal::Flag) => self.admin = Some(true),
            ("dontfrag", FieldVal::Bool(v)) => self.dontfrag = Some(*v),
            ("dontfrag", FieldVal::Flag) => self.dontfrag = Some(true),
            ("custody", FieldVal::Bool(v)) => self.custody = Some(*v),
            ("custody", FieldVal::Flag) => self.custody = Some(true),
            ("singleton", FieldVal::Bool(v)) => self.singleton = Some(*v),
            ("singleton", FieldVal::Flag) => self.singleton = Some(true),
            ("priority", FieldVal::Str(v)) => self.priority = Some(*v),
            ("timestamp", FieldVal::U64(v)) => {
                self.timestamp = Some(u32::try_from(*v).map_err(|_| "timestamp out of range")?)
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u32::try_from(*v).map_err(|_| "seqno out of range")?)
            }
            ("lifetime", FieldVal::U64(v)) => {
                self.lifetime = Some(u32::try_from(*v).map_err(|_| "lifetime out of range")?)
            }
            ("dict", FieldVal::Str(v)) => self.dict = Some(*v),
            ("data", FieldVal::Str(v)) => self.data = Some(*v),
            ("hexdata", FieldVal::Bytes(v)) => self.hexdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
