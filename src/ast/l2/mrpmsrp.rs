//! IEEE 802.1Qat Multiple Stream Reservation Protocol (`mrpmsrp`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE 802.1Qat-2010 / IEEE 802.1Q. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// IEEE 802.1Qat Multiple Stream Reservation Protocol (`mrpmsrp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MrpmsrpSpec {
    /// MSRP protocol version (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// Attribute type (1=TalkerAdv, 2=TalkerFail, 3=Listener, 4=Domain) (`attrtype`, range/enum: `1..4`).
    pub attrtype: Option<u8>,
    /// Attribute length in octets (`attrlen`, range/enum: `4..34`).
    pub attrlen: Option<u8>,
    /// AttributeListLength (`listlen`, range/enum: `0..65535`).
    pub listlen: Option<u16>,
    /// LeaveAllEvent value (`leaveall`, range/enum: `0..7`).
    pub leaveall: Option<u8>,
    /// NumberOfValues (`numvals`, range/enum: `0..8191`).
    pub numvals: Option<u16>,
    /// SR class ID (6=Class A, 5=Class B) (`srclassid`, range/enum: `0..255`).
    pub srclassid: Option<u8>,
    /// SR class priority (`srclassprio`, range/enum: `0..7`).
    pub srclassprio: Option<u8>,
    /// SR class VLAN ID (`srvid`, range/enum: `0..4095`).
    pub srvid: Option<u16>,
    /// 64-bit Talker/Listener Stream ID (`streamid`, range/enum: `0..2^64-1`).
    pub streamid: Option<u64>,
    /// Talker stream destination MAC (`dstaddr`, range/enum: `MAC`).
    pub dstaddr: Option<[u8; 6]>,
    /// TSpec MaxFrameSize (`framesize`, range/enum: `0..65535`).
    pub framesize: Option<u16>,
    /// TSpec MaxIntervalFrames (`interval`, range/enum: `0..65535`).
    pub interval: Option<u16>,
    /// Accumulated latency (ns) (`accumlat`, range/enum: `0..2^32-1`).
    pub accumlat: Option<u32>,
    /// First three-packed attribute event (`event1`, range/enum: `0..5`).
    pub event1: Option<u8>,
}

impl<'a> MrpmsrpSpec {
    /// Applies a single parsed `mrpmsrp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("attrtype", FieldVal::U64(v)) => {
                self.attrtype = Some(u8::try_from(*v).map_err(|_| "attrtype out of range")?)
            }
            ("attrlen", FieldVal::U64(v)) => {
                self.attrlen = Some(u8::try_from(*v).map_err(|_| "attrlen out of range")?)
            }
            ("listlen", FieldVal::U64(v)) => {
                self.listlen = Some(u16::try_from(*v).map_err(|_| "listlen out of range")?)
            }
            ("leaveall", FieldVal::U64(v)) => {
                self.leaveall = Some(u8::try_from(*v).map_err(|_| "leaveall out of range")?)
            }
            ("numvals", FieldVal::U64(v)) => {
                self.numvals = Some(u16::try_from(*v).map_err(|_| "numvals out of range")?)
            }
            ("srclassid", FieldVal::U64(v)) => {
                self.srclassid = Some(u8::try_from(*v).map_err(|_| "srclassid out of range")?)
            }
            ("srclassprio", FieldVal::U64(v)) => {
                self.srclassprio = Some(u8::try_from(*v).map_err(|_| "srclassprio out of range")?)
            }
            ("srvid", FieldVal::U64(v)) => {
                self.srvid = Some(u16::try_from(*v).map_err(|_| "srvid out of range")?)
            }
            ("streamid", FieldVal::U64(v)) => self.streamid = Some(*v),
            ("dstaddr", FieldVal::Mac(v)) => self.dstaddr = Some(*v),
            ("framesize", FieldVal::U64(v)) => {
                self.framesize = Some(u16::try_from(*v).map_err(|_| "framesize out of range")?)
            }
            ("interval", FieldVal::U64(v)) => {
                self.interval = Some(u16::try_from(*v).map_err(|_| "interval out of range")?)
            }
            ("accumlat", FieldVal::U64(v)) => {
                self.accumlat = Some(u32::try_from(*v).map_err(|_| "accumlat out of range")?)
            }
            ("event1", FieldVal::U64(v)) => {
                self.event1 = Some(u8::try_from(*v).map_err(|_| "event1 out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
