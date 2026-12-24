//! NMEA 0183 Marine GPS/Navigation (`nmea0183`) Abstract Syntax Tree definitions.
//!
//! Standard: NMEA 0183 Standard v4.11 (ASCII over UDP 10110). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// NMEA 0183 Marine GPS/Navigation (`nmea0183`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Nmea0183Spec<'a> {
    /// NMEA talker ID (GP, GN, GL, GA, II, AI) (`talker`, range/enum: `2 uppercase letters`).
    pub talker: Option<&'a str>,
    /// Sentence formatter (GGA, RMC, GLL, VTG, DPT, MWV) (`sentence`, range/enum: `3 uppercase letters`).
    pub sentence: Option<&'a str>,
    /// Comma-separated sentence fields (`fields`, range/enum: `0..200 bytes`).
    pub fields: Option<&'a str>,
    /// Override XOR checksum (empty = auto-compute) (`checksum`, range/enum: `0..2 hex chars`).
    pub checksum: Option<&'a str>,
}

impl<'a> Nmea0183Spec<'a> {
    /// Applies a single parsed `nmea0183` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("talker", FieldVal::Str(v)) => self.talker = Some(*v),
            ("sentence", FieldVal::Str(v)) => self.sentence = Some(*v),
            ("fields", FieldVal::Str(v)) => self.fields = Some(*v),
            ("checksum", FieldVal::Str(v)) => self.checksum = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
