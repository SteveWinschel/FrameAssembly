//! Check Point High Availability Protocol (CPHA) (`cpha`) Abstract Syntax Tree definitions.
//!
//! Standard: Check Point ClusterXL CPHA (UDP 8116). Layer: `L3` (`L3Udp`).

use crate::ast::field_bag::FieldVal;

/// Check Point High Availability Protocol (CPHA) (`cpha`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CphaSpec {
    /// CPHA magic number (0x1A90) (`magic`, range/enum: `0..65535`).
    pub magic: Option<u16>,
    /// CPHA protocol version (`version`, range/enum: `1..255`).
    pub version: Option<u8>,
    /// CPHA opcode (1=FWHAP_REPORT, ...) (`opcode`, range/enum: `1..16`).
    pub opcode: Option<u8>,
    /// Cluster ID (`clusterid`, range/enum: `0..65535`).
    pub clusterid: Option<u16>,
    /// Cluster member ID (`memberid`, range/enum: `0..65535`).
    pub memberid: Option<u16>,
    /// Cluster state code (`state`, range/enum: `0..255`).
    pub state: Option<u8>,
    /// Member priority (`priority`, range/enum: `0..255`).
    pub priority: Option<u8>,
    /// Packet sequence number (`seqno`, range/enum: `0..4294967295`).
    pub seqno: Option<u32>,
    /// HA seed/hash (`seed`, range/enum: `0..4294967295`).
    pub seed: Option<u32>,
    /// Monitored interface index (`ifnum`, range/enum: `0..65535`).
    pub ifnum: Option<u16>,
}

impl<'a> CphaSpec {
    /// Applies a single parsed `cpha` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("magic", FieldVal::U64(v)) => {
                self.magic = Some(u16::try_from(*v).map_err(|_| "magic out of range")?)
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u8::try_from(*v).map_err(|_| "opcode out of range")?)
            }
            ("clusterid", FieldVal::U64(v)) => {
                self.clusterid = Some(u16::try_from(*v).map_err(|_| "clusterid out of range")?)
            }
            ("memberid", FieldVal::U64(v)) => {
                self.memberid = Some(u16::try_from(*v).map_err(|_| "memberid out of range")?)
            }
            ("state", FieldVal::U64(v)) => {
                self.state = Some(u8::try_from(*v).map_err(|_| "state out of range")?)
            }
            ("priority", FieldVal::U64(v)) => {
                self.priority = Some(u8::try_from(*v).map_err(|_| "priority out of range")?)
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u32::try_from(*v).map_err(|_| "seqno out of range")?)
            }
            ("seed", FieldVal::U64(v)) => {
                self.seed = Some(u32::try_from(*v).map_err(|_| "seed out of range")?)
            }
            ("ifnum", FieldVal::U64(v)) => {
                self.ifnum = Some(u16::try_from(*v).map_err(|_| "ifnum out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
