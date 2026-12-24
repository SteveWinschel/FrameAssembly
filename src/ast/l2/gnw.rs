//! ETSI GeoNetworking (ITS-G5 / V2X) (`gnw`) Abstract Syntax Tree definitions.
//!
//! Standard: ETSI EN 302 636-4-1 v1.4.1. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// ETSI GeoNetworking (ITS-G5 / V2X) (`gnw`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GnwSpec {
    /// GeoNetworking version (1) (`version`, range/enum: `0..15`).
    pub version: Option<u8>,
    /// Basic Next Header (0=Any, 1=Common, 2=Secured) (`basicnh`, range/enum: `0..2`).
    pub basicnh: Option<u8>,
    /// Encoded packet lifetime (`lifetime`, range/enum: `0..255`).
    pub lifetime: Option<u8>,
    /// Remaining hop limit (`rhl`, range/enum: `0..255`).
    pub rhl: Option<u8>,
    /// Common Next Header (0=Any, 1=BTP-A, 2=BTP-B, 3=IPv6) (`commonnh`, range/enum: `0..3`).
    pub commonnh: Option<u8>,
    /// Header Type (1=Beacon, 2=GeoUnicast, 4=GeoBroadcast, 5=TSB) (`htype`, range/enum: `0..6`).
    pub htype: Option<u8>,
    /// Header Subtype (`hstype`, range/enum: `0..15`).
    pub hstype: Option<u8>,
    /// Traffic Class (`tcval`, range/enum: `0..255`).
    pub tcval: Option<u8>,
    /// Common Header Flags (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// Maximum Hop Limit (`mhl`, range/enum: `0..255`).
    pub mhl: Option<u8>,
    /// GN Address MID (6 bytes) (`gnaddr`, range/enum: `MAC`).
    pub gnaddr: Option<[u8; 6]>,
    /// Sender latitude (1/10 microdegree) (`lat`, range/enum: `-900000000..900000000`).
    pub lat: Option<i32>,
    /// Sender longitude (1/10 microdegree) (`lon`, range/enum: `-1800000000..1800000000`).
    pub lon: Option<i32>,
    /// Sender speed (0.01 m/s) (`speed`, range/enum: `-16383..16383`).
    pub speed: Option<i16>,
    /// Sender heading (0.1 degree) (`heading`, range/enum: `0..3600`).
    pub heading: Option<u16>,
}

impl<'a> GnwSpec {
    /// Applies a single parsed `gnw` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("basicnh", FieldVal::U64(v)) => {
                self.basicnh = Some(u8::try_from(*v).map_err(|_| "basicnh out of range")?)
            }
            ("lifetime", FieldVal::U64(v)) => {
                self.lifetime = Some(u8::try_from(*v).map_err(|_| "lifetime out of range")?)
            }
            ("rhl", FieldVal::U64(v)) => {
                self.rhl = Some(u8::try_from(*v).map_err(|_| "rhl out of range")?)
            }
            ("commonnh", FieldVal::U64(v)) => {
                self.commonnh = Some(u8::try_from(*v).map_err(|_| "commonnh out of range")?)
            }
            ("htype", FieldVal::U64(v)) => {
                self.htype = Some(u8::try_from(*v).map_err(|_| "htype out of range")?)
            }
            ("hstype", FieldVal::U64(v)) => {
                self.hstype = Some(u8::try_from(*v).map_err(|_| "hstype out of range")?)
            }
            ("tcval", FieldVal::U64(v)) => {
                self.tcval = Some(u8::try_from(*v).map_err(|_| "tcval out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("mhl", FieldVal::U64(v)) => {
                self.mhl = Some(u8::try_from(*v).map_err(|_| "mhl out of range")?)
            }
            ("gnaddr", FieldVal::Mac(v)) => self.gnaddr = Some(*v),
            ("lat", FieldVal::I64(v)) => {
                self.lat = Some(i32::try_from(*v).map_err(|_| "lat out of range")?)
            }
            ("lon", FieldVal::I64(v)) => {
                self.lon = Some(i32::try_from(*v).map_err(|_| "lon out of range")?)
            }
            ("speed", FieldVal::I64(v)) => {
                self.speed = Some(i16::try_from(*v).map_err(|_| "speed out of range")?)
            }
            ("heading", FieldVal::U64(v)) => {
                self.heading = Some(u16::try_from(*v).map_err(|_| "heading out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
