//! Cisco ERSPAN Type III Marker Packet (`erspanmarker`) Abstract Syntax Tree definitions.
//!
//! Standard: Cisco ERSPAN3 Marker Packet Header. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// Cisco ERSPAN Type III Marker Packet (`erspanmarker`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ErspanmarkerSpec {
    /// Marker version (`version`, range/enum: `0..15`).
    pub version: Option<u8>,
    /// Marker type (`mtype`, range/enum: `0..15`).
    pub mtype: Option<u8>,
    /// ERSPAN session ID (`ssid`, range/enum: `0..255`).
    pub ssid: Option<u8>,
    /// ASIC timestamp granularity (`granularity`, range/enum: `0..255`).
    pub granularity: Option<u8>,
    /// UTC offset (`utcoffset`, range/enum: `0..255`).
    pub utcoffset: Option<u8>,
    /// 48-bit ASIC timestamp (`asicts`, range/enum: `0..281474976710655`).
    pub asicts: Option<u64>,
    /// UTC seconds (`utcsec`, range/enum: `0..4294967295`).
    pub utcsec: Option<u32>,
    /// UTC microseconds (`utcusec`, range/enum: `0..999999`).
    pub utcusec: Option<u32>,
    /// Marker sequence number (`seqno`, range/enum: `0..4294967295`).
    pub seqno: Option<u32>,
}

impl<'a> ErspanmarkerSpec {
    /// Applies a single parsed `erspanmarker` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("mtype", FieldVal::U64(v)) => {
                self.mtype = Some(u8::try_from(*v).map_err(|_| "mtype out of range")?);
            }
            ("ssid", FieldVal::U64(v)) => {
                self.ssid = Some(u8::try_from(*v).map_err(|_| "ssid out of range")?);
            }
            ("granularity", FieldVal::U64(v)) => {
                self.granularity = Some(u8::try_from(*v).map_err(|_| "granularity out of range")?);
            }
            ("utcoffset", FieldVal::U64(v)) => {
                self.utcoffset = Some(u8::try_from(*v).map_err(|_| "utcoffset out of range")?);
            }
            ("asicts", FieldVal::U64(v)) => self.asicts = Some(*v),
            ("utcsec", FieldVal::U64(v)) => {
                self.utcsec = Some(u32::try_from(*v).map_err(|_| "utcsec out of range")?);
            }
            ("utcusec", FieldVal::U64(v)) => {
                self.utcusec = Some(u32::try_from(*v).map_err(|_| "utcusec out of range")?);
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u32::try_from(*v).map_err(|_| "seqno out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
