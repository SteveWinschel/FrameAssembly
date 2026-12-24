//! Cisco Port Aggregation Protocol (PAgP) (`pagp`) Abstract Syntax Tree definitions.
//!
//! Standard: Cisco PAgP Protocol (SNAP 00:00:0C PID 0x0104). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// Cisco Port Aggregation Protocol (PAgP) (`pagp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PagpSpec {
    /// PAgP version (1) (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// PDU type (1=Info, 2=Flush) (`pdutype`, range/enum: `1..2`).
    pub pdutype: Option<u8>,
    /// PAgP flags (slowhello, autolearn, consistent) (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// Local device ID MAC (`localdevid`, range/enum: `MAC`).
    pub localdevid: Option<[u8; 6]>,
    /// Local learn capability (`locallearn`, range/enum: `0..65535`).
    pub locallearn: Option<u16>,
    /// Local port priority (`localprio`, range/enum: `0..255`).
    pub localprio: Option<u8>,
    /// Local sent port index (`localif`, range/enum: `0..255`).
    pub localif: Option<u8>,
    /// Local group capability (`localgroup`, range/enum: `0..4294967295`).
    pub localgroup: Option<u32>,
    /// Partner device ID MAC (`partnerdevid`, range/enum: `MAC`).
    pub partnerdevid: Option<[u8; 6]>,
    /// Partner group capability (`partnergroup`, range/enum: `0..4294967295`).
    pub partnergroup: Option<u32>,
    /// Partner port index (`partnerif`, range/enum: `0..255`).
    pub partnerif: Option<u8>,
    /// Local/partner AgPort ID (`agport`, range/enum: `0..65535`).
    pub agport: Option<u16>,
}

impl<'a> PagpSpec {
    /// Applies a single parsed `pagp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("pdutype", FieldVal::U64(v)) => {
                self.pdutype = Some(u8::try_from(*v).map_err(|_| "pdutype out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("localdevid", FieldVal::Mac(v)) => self.localdevid = Some(*v),
            ("locallearn", FieldVal::U64(v)) => {
                self.locallearn = Some(u16::try_from(*v).map_err(|_| "locallearn out of range")?)
            }
            ("localprio", FieldVal::U64(v)) => {
                self.localprio = Some(u8::try_from(*v).map_err(|_| "localprio out of range")?)
            }
            ("localif", FieldVal::U64(v)) => {
                self.localif = Some(u8::try_from(*v).map_err(|_| "localif out of range")?)
            }
            ("localgroup", FieldVal::U64(v)) => {
                self.localgroup = Some(u32::try_from(*v).map_err(|_| "localgroup out of range")?)
            }
            ("partnerdevid", FieldVal::Mac(v)) => self.partnerdevid = Some(*v),
            ("partnergroup", FieldVal::U64(v)) => {
                self.partnergroup =
                    Some(u32::try_from(*v).map_err(|_| "partnergroup out of range")?)
            }
            ("partnerif", FieldVal::U64(v)) => {
                self.partnerif = Some(u8::try_from(*v).map_err(|_| "partnerif out of range")?)
            }
            ("agport", FieldVal::U64(v)) => {
                self.agport = Some(u16::try_from(*v).map_err(|_| "agport out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
