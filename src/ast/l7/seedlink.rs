//! SeedLink Seismology Waveform Streaming (`seedlink`) Abstract Syntax Tree definitions.
//!
//! Standard: GEOFON SeedLink v3.1 Spec (<https://www.seiscomp.de/doc/apps/seedlink.html>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// SeedLink Seismology Waveform Streaming (`seedlink`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SeedlinkSpec<'a> {
    /// SeedLink command (`command`, range/enum: `HELLO|STATION|SELECT|DATA|FETCH|TIME|END|CAT|INFO|BYE`).
    pub command: Option<&'a str>,
    /// Station code (e.g. ANMO) (`station`, range/enum: `ASCII`).
    pub station: Option<&'a str>,
    /// Network code (e.g. IU) (`network`, range/enum: `ASCII`).
    pub network: Option<&'a str>,
    /// Channel selector (e.g. BHZ.D) (`selector`, range/enum: `ASCII`).
    pub selector: Option<&'a str>,
    /// Optional starting sequence (`seqnum`, range/enum: `6 hex`).
    pub seqnum: Option<&'a str>,
    /// Server response override (`response`, range/enum: `UTF-8`).
    pub response: Option<&'a str>,
}

impl<'a> SeedlinkSpec<'a> {
    /// Applies a single parsed `seedlink` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("command", FieldVal::Str(v)) => self.command = Some(*v),
            ("station", FieldVal::Str(v)) => self.station = Some(*v),
            ("network", FieldVal::Str(v)) => self.network = Some(*v),
            ("selector", FieldVal::Str(v)) => self.selector = Some(*v),
            ("seqnum", FieldVal::Str(v)) => self.seqnum = Some(*v),
            ("response", FieldVal::Str(v)) => self.response = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
