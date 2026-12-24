//! NetBIOS Frames Protocol (NBF) over LLC (SAP 0xF0) (`netbiosllc`) Abstract Syntax Tree definitions.
//!
//! Standard: IBM NetBIOS Frames / RFC 1001/1002 precursor (DSAP/SSAP 0xF0). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// NetBIOS Frames Protocol (NBF) over LLC (SAP 0xF0) (`netbiosllc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NetbiosllcSpec<'a> {
    /// NetBIOS header length (LE) (`nblen`, range/enum: `14..65535`).
    pub nblen: Option<u16>,
    /// NetBIOS delimiter (0xEFFF LE = 0xFFEF) (`delim`, range/enum: `0..65535`).
    pub delim: Option<u16>,
    /// NetBIOS command (0x0A=ADD_NAME_QUERY, 0x0E=NAME_QUERY) (`nbcmd`, range/enum: `0..255`).
    pub nbcmd: Option<u8>,
    /// Optional data byte 1 (`optdata1`, range/enum: `0..255`).
    pub optdata1: Option<u8>,
    /// Optional data 2 (`optdata2`, range/enum: `0..65535`).
    pub optdata2: Option<u16>,
    /// Transmit correlator (`nbxmit`, range/enum: `0..65535`).
    pub nbxmit: Option<u16>,
    /// Response correlator (`nbrsp`, range/enum: `0..65535`).
    pub nbrsp: Option<u16>,
    /// 16-byte NetBIOS destination name (`destname`, range/enum: `ascii<=16`).
    pub destname: Option<&'a str>,
    /// 16-byte NetBIOS source name (`srcname`, range/enum: `ascii<=16`).
    pub srcname: Option<&'a str>,
}

impl<'a> NetbiosllcSpec<'a> {
    /// Applies a single parsed `netbiosllc` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("nblen", FieldVal::U64(v)) => {
                self.nblen = Some(u16::try_from(*v).map_err(|_| "nblen out of range")?);
            }
            ("delim", FieldVal::U64(v)) => {
                self.delim = Some(u16::try_from(*v).map_err(|_| "delim out of range")?);
            }
            ("nbcmd", FieldVal::U64(v)) => {
                self.nbcmd = Some(u8::try_from(*v).map_err(|_| "nbcmd out of range")?);
            }
            ("optdata1", FieldVal::U64(v)) => {
                self.optdata1 = Some(u8::try_from(*v).map_err(|_| "optdata1 out of range")?);
            }
            ("optdata2", FieldVal::U64(v)) => {
                self.optdata2 = Some(u16::try_from(*v).map_err(|_| "optdata2 out of range")?);
            }
            ("nbxmit", FieldVal::U64(v)) => {
                self.nbxmit = Some(u16::try_from(*v).map_err(|_| "nbxmit out of range")?);
            }
            ("nbrsp", FieldVal::U64(v)) => {
                self.nbrsp = Some(u16::try_from(*v).map_err(|_| "nbrsp out of range")?);
            }
            ("destname", FieldVal::Str(v)) => self.destname = Some(*v),
            ("srcname", FieldVal::Str(v)) => self.srcname = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
