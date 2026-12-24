//! ZigBee Application Support Layer (APS) (`zbeeaps`) Abstract Syntax Tree definitions.
//!
//! Standard: ZigBee PRO R22 §2.2.5. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// ZigBee Application Support Layer (APS) (`zbeeaps`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ZbeeapsSpec {
    /// PAN ID (`panid`, range/enum: `0..65535`).
    pub panid: Option<u16>,
    /// NWK destination (`nwkdst`, range/enum: `0..65535`).
    pub nwkdst: Option<u16>,
    /// NWK source (`nwksrc`, range/enum: `0..65535`).
    pub nwksrc: Option<u16>,
    /// APS Frame Control (`apsfcf`, range/enum: `0..255`).
    pub apsfcf: Option<u8>,
    /// Destination endpoint (`dstep`, range/enum: `0..255`).
    pub dstep: Option<u8>,
    /// APS Cluster ID (`clusterid`, range/enum: `0..65535`).
    pub clusterid: Option<u16>,
    /// APS Profile ID (0x0104 HA) (`profileid`, range/enum: `0..65535`).
    pub profileid: Option<u16>,
    /// Source endpoint (`srcep`, range/enum: `0..255`).
    pub srcep: Option<u8>,
    /// APS counter (`apscnt`, range/enum: `0..255`).
    pub apscnt: Option<u8>,
}

impl<'a> ZbeeapsSpec {
    /// Applies a single parsed `zbeeaps` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("panid", FieldVal::U64(v)) => {
                self.panid = Some(u16::try_from(*v).map_err(|_| "panid out of range")?);
            }
            ("nwkdst", FieldVal::U64(v)) => {
                self.nwkdst = Some(u16::try_from(*v).map_err(|_| "nwkdst out of range")?);
            }
            ("nwksrc", FieldVal::U64(v)) => {
                self.nwksrc = Some(u16::try_from(*v).map_err(|_| "nwksrc out of range")?);
            }
            ("apsfcf", FieldVal::U64(v)) => {
                self.apsfcf = Some(u8::try_from(*v).map_err(|_| "apsfcf out of range")?);
            }
            ("dstep", FieldVal::U64(v)) => {
                self.dstep = Some(u8::try_from(*v).map_err(|_| "dstep out of range")?);
            }
            ("clusterid", FieldVal::U64(v)) => {
                self.clusterid = Some(u16::try_from(*v).map_err(|_| "clusterid out of range")?);
            }
            ("profileid", FieldVal::U64(v)) => {
                self.profileid = Some(u16::try_from(*v).map_err(|_| "profileid out of range")?);
            }
            ("srcep", FieldVal::U64(v)) => {
                self.srcep = Some(u8::try_from(*v).map_err(|_| "srcep out of range")?);
            }
            ("apscnt", FieldVal::U64(v)) => {
                self.apscnt = Some(u8::try_from(*v).map_err(|_| "apscnt out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
