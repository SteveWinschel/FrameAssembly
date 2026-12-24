//! ZigBee Device Profile (ZDP) (`zbeezdp`) Abstract Syntax Tree definitions.
//!
//! Standard: ZigBee PRO R22 §2.4. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ZigBee Device Profile (ZDP) (`zbeezdp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ZbeezdpSpec {
    /// PAN ID (`panid`, range/enum: `0..65535`).
    pub panid: Option<u16>,
    /// ZDP Cluster ID (0x0006 Match_Desc_req) (`clusterid`, range/enum: `0..65535`).
    pub clusterid: Option<u16>,
    /// ZDP Sequence Number (`zdpseq`, range/enum: `0..255`).
    pub zdpseq: Option<u8>,
    /// NWK address of interest (`nwkaddr`, range/enum: `0..65535`).
    pub nwkaddr: Option<u16>,
    /// Target Application Profile ID (`profileid`, range/enum: `0..65535`).
    pub profileid: Option<u16>,
    /// Cluster lists payload (`zdpdata`, range/enum: `0..90B`).
    pub zdpdata: Option<Vec<u8>>,
}

impl<'a> ZbeezdpSpec {
    /// Applies a single parsed `zbeezdp` modifier onto this specification.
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
            ("zdpseq", FieldVal::U64(v)) => {
                self.zdpseq = Some(u8::try_from(*v).map_err(|_| "zdpseq out of range")?);
            }
            ("nwkaddr", FieldVal::U64(v)) => {
                self.nwkaddr = Some(u16::try_from(*v).map_err(|_| "nwkaddr out of range")?);
            }
            ("profileid", FieldVal::U64(v)) => {
                self.profileid = Some(u16::try_from(*v).map_err(|_| "profileid out of range")?);
            }
            ("zdpdata", FieldVal::Bytes(v)) => self.zdpdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
