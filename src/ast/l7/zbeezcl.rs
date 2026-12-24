//! ZigBee Cluster Library (ZCL) (`zbeezcl`) Abstract Syntax Tree definitions.
//!
//! Standard: ZigBee ZCL Specification Rev 8. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ZigBee Cluster Library (ZCL) (`zbeezcl`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ZbeezclSpec {
    /// PAN ID (`panid`, range/enum: `0..65535`).
    pub panid: Option<u16>,
    /// ZCL Cluster ID (0x0006 On/Off) (`clusterid`, range/enum: `0..65535`).
    pub clusterid: Option<u16>,
    /// ZigBee Profile ID (`profileid`, range/enum: `0..65535`).
    pub profileid: Option<u16>,
    /// ZCL Frame Control (`zclfc`, range/enum: `0..255`).
    pub zclfc: Option<u8>,
    /// ZCL Transaction Sequence Number (`zclseq`, range/enum: `0..255`).
    pub zclseq: Option<u8>,
    /// ZCL Command ID (0=Read Attrs) (`zclcmd`, range/enum: `0..255`).
    pub zclcmd: Option<u8>,
    /// Attribute ID (`attrid`, range/enum: `0..65535`).
    pub attrid: Option<u16>,
    /// Additional ZCL payload (`zcldata`, range/enum: `0..90B`).
    pub zcldata: Option<Vec<u8>>,
}

impl<'a> ZbeezclSpec {
    /// Applies a single parsed `zbeezcl` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("panid", FieldVal::U64(v)) => {
                self.panid = Some(u16::try_from(*v).map_err(|_| "panid out of range")?);
            }
            ("clusterid", FieldVal::U64(v)) => {
                self.clusterid = Some(u16::try_from(*v).map_err(|_| "clusterid out of range")?);
            }
            ("profileid", FieldVal::U64(v)) => {
                self.profileid = Some(u16::try_from(*v).map_err(|_| "profileid out of range")?);
            }
            ("zclfc", FieldVal::U64(v)) => {
                self.zclfc = Some(u8::try_from(*v).map_err(|_| "zclfc out of range")?);
            }
            ("zclseq", FieldVal::U64(v)) => {
                self.zclseq = Some(u8::try_from(*v).map_err(|_| "zclseq out of range")?);
            }
            ("zclcmd", FieldVal::U64(v)) => {
                self.zclcmd = Some(u8::try_from(*v).map_err(|_| "zclcmd out of range")?);
            }
            ("attrid", FieldVal::U64(v)) => {
                self.attrid = Some(u16::try_from(*v).map_err(|_| "attrid out of range")?);
            }
            ("zcldata", FieldVal::Bytes(v)) => self.zcldata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
