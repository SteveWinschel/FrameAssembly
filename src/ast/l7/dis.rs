//! Distributed Interactive Simulation (DIS) (`dis`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE 1278.1 / SISO-REF-010. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// Distributed Interactive Simulation (DIS) (`dis`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DisSpec<'a> {
    /// DIS protocol version (5=1995, 6=1998, 7=2012) (`version`, range/enum: `1..=7`).
    pub version: Option<u8>,
    /// Simulation exercise identifier (`exerciseid`, range/enum: `0..=255`).
    pub exerciseid: Option<u8>,
    /// DIS PDU type (default 1 Entity State) (`pdutype`, range/enum: `entitystate|fire|detonation|service|collision|ack|comment|u8`).
    pub pdutype: Option<&'a str>,
    /// DIS protocol family (1=Entity Info, 2=Warfare, 4=Radio) (`family`, range/enum: `1..=13`).
    pub family: Option<u8>,
    /// 32-bit DIS relative/absolute timestamp (`timestamp`, range/enum: `0..=4294967295`).
    pub timestamp: Option<u32>,
    /// Entity ID Site number (`site`, range/enum: `0..=65535`).
    pub site: Option<u16>,
    /// Entity ID Application number (`appid`, range/enum: `0..=65535`).
    pub appid: Option<u16>,
    /// Entity ID Entity number (`entityid`, range/enum: `0..=65535`).
    pub entityid: Option<u16>,
    /// Force ID (0=Other, 1=Friendly, 2=Opposing, 3=Neutral) (`forceid`, range/enum: `0..=255`).
    pub forceid: Option<u8>,
    /// Entity Type Kind (`kind`, range/enum: `0..=255`).
    pub kind: Option<u8>,
    /// Entity Type Domain (1=Land, 2=Air, 3=Surface, 4=Subsurface, 5=Space) (`domain`, range/enum: `0..=255`).
    pub domain: Option<u8>,
    /// Entity Type Country code (`country`, range/enum: `0..=65535`).
    pub country: Option<u16>,
    /// Entity marking/callsign string (`marking`, range/enum: `0..=11 ASCII`).
    pub marking: Option<&'a str>,
    /// DIS header padding/status field (`padding`, range/enum: `0..=65535`).
    pub padding: Option<u16>,
}

impl<'a> DisSpec<'a> {
    /// Applies a single parsed `dis` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("exerciseid", FieldVal::U64(v)) => {
                self.exerciseid = Some(u8::try_from(*v).map_err(|_| "exerciseid out of range")?)
            }
            ("pdutype", FieldVal::Str(v)) => self.pdutype = Some(*v),
            ("family", FieldVal::U64(v)) => {
                self.family = Some(u8::try_from(*v).map_err(|_| "family out of range")?)
            }
            ("timestamp", FieldVal::U64(v)) => {
                self.timestamp = Some(u32::try_from(*v).map_err(|_| "timestamp out of range")?)
            }
            ("site", FieldVal::U64(v)) => {
                self.site = Some(u16::try_from(*v).map_err(|_| "site out of range")?)
            }
            ("appid", FieldVal::U64(v)) => {
                self.appid = Some(u16::try_from(*v).map_err(|_| "appid out of range")?)
            }
            ("entityid", FieldVal::U64(v)) => {
                self.entityid = Some(u16::try_from(*v).map_err(|_| "entityid out of range")?)
            }
            ("forceid", FieldVal::U64(v)) => {
                self.forceid = Some(u8::try_from(*v).map_err(|_| "forceid out of range")?)
            }
            ("kind", FieldVal::U64(v)) => {
                self.kind = Some(u8::try_from(*v).map_err(|_| "kind out of range")?)
            }
            ("domain", FieldVal::U64(v)) => {
                self.domain = Some(u8::try_from(*v).map_err(|_| "domain out of range")?)
            }
            ("country", FieldVal::U64(v)) => {
                self.country = Some(u16::try_from(*v).map_err(|_| "country out of range")?)
            }
            ("marking", FieldVal::Str(v)) => self.marking = Some(*v),
            ("padding", FieldVal::U64(v)) => {
                self.padding = Some(u16::try_from(*v).map_err(|_| "padding out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
