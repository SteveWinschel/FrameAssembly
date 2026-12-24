//! Device Level Ring (`dlr`) Abstract Syntax Tree definitions.
//!
//! Standard: ODVA CIP Volume 2 (EtherNet/IP DLR, EtherType 0x80E1). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// Device Level Ring (`dlr`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DlrSpec {
    /// Ring sub-type ('enip.dlr.ringsubtype'). (`subtype`, range/enum: `0..=255`).
    pub subtype: Option<u8>,
    /// Ring protocol version ('enip.dlr.protversion'). (`version`, range/enum: `0..=255`).
    pub version: Option<u8>,
    /// Frame type ('1'=Beacon, '2'=NeighborCheckReq, '3'=Rsp, '4'=LinkStat, '5'=LocateFault, '6'=Announce, '7'=SignOn, '8'=Advertise). (`frametype`, range/enum: `1..=8`).
    pub frametype: Option<u8>,
    /// DLR source port ('0'=Unknown, '1'=Port1, '2'=Port2, 'enip.dlr.sourceport'). (`dlrport`, range/enum: `0..=2`).
    pub dlrport: Option<u8>,
    /// Source node IPv4 address ('enip.dlr.sourceip'). (`sourceip`, range/enum: `IPv4`).
    pub sourceip: Option<IpAddr>,
    /// Frame sequence ID ('enip.dlr.seqid'). (`seqid`, range/enum: `0..=0xffffffff`).
    pub seqid: Option<u32>,
    /// Beacon ring state ('1'=Normal, '2'=Fault, 'enip.dlr.state'). (`ringstate`, range/enum: `1..=2`).
    pub ringstate: Option<u8>,
    /// Supervisor precedence ('enip.dlr.supervisorprecedence'). (`precedence`, range/enum: `0..=255`).
    pub precedence: Option<u8>,
    /// Beacon interval in microseconds ('enip.dlr.beaconinterval'). (`interval`, range/enum: `0..=0xffffffff`).
    pub interval: Option<u32>,
    /// Beacon timeout in microseconds ('enip.dlr.beacontimeout'). (`timeout`, range/enum: `0..=0xffffffff`).
    pub timeout: Option<u32>,
    /// SignOn node count ('enip.dlr.sonumnodes'). (`numnodes`, range/enum: `0..=65535`).
    pub numnodes: Option<u16>,
    /// Link/Neighbor status Port 1 active flag. (`port1active`, range/enum: `bool`).
    pub port1active: Option<bool>,
    /// Link/Neighbor status Port 2 active flag. (`port2active`, range/enum: `bool`).
    pub port2active: Option<bool>,
}

impl<'a> DlrSpec {
    /// Applies a single parsed `dlr` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("subtype", FieldVal::U64(v)) => {
                self.subtype = Some(u8::try_from(*v).map_err(|_| "subtype out of range")?)
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("frametype", FieldVal::U64(v)) => {
                self.frametype = Some(u8::try_from(*v).map_err(|_| "frametype out of range")?)
            }
            ("dlrport", FieldVal::U64(v)) => {
                self.dlrport = Some(u8::try_from(*v).map_err(|_| "dlrport out of range")?)
            }
            ("sourceip", FieldVal::Ip(v)) => self.sourceip = Some(*v),
            ("seqid", FieldVal::U64(v)) => {
                self.seqid = Some(u32::try_from(*v).map_err(|_| "seqid out of range")?)
            }
            ("ringstate", FieldVal::U64(v)) => {
                self.ringstate = Some(u8::try_from(*v).map_err(|_| "ringstate out of range")?)
            }
            ("precedence", FieldVal::U64(v)) => {
                self.precedence = Some(u8::try_from(*v).map_err(|_| "precedence out of range")?)
            }
            ("interval", FieldVal::U64(v)) => {
                self.interval = Some(u32::try_from(*v).map_err(|_| "interval out of range")?)
            }
            ("timeout", FieldVal::U64(v)) => {
                self.timeout = Some(u32::try_from(*v).map_err(|_| "timeout out of range")?)
            }
            ("numnodes", FieldVal::U64(v)) => {
                self.numnodes = Some(u16::try_from(*v).map_err(|_| "numnodes out of range")?)
            }
            ("port1active", FieldVal::Bool(v)) => self.port1active = Some(*v),
            ("port1active", FieldVal::Flag) => self.port1active = Some(true),
            ("port2active", FieldVal::Bool(v)) => self.port2active = Some(*v),
            ("port2active", FieldVal::Flag) => self.port2active = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
