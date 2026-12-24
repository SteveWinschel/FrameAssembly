//! IEEE 802.21 Media Independent Handover (MIH) (`mih`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE Std 802.21-2008. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// IEEE 802.21 Media Independent Handover (MIH) (`mih`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MihSpec {
    /// MIH protocol version (1) (`version`, range/enum: `0..15`).
    pub version: Option<u8>,
    /// ACK-Req flag (`ackreq`, range/enum: `bool`).
    pub ackreq: Option<bool>,
    /// ACK-Rsp flag (`ackrsp`, range/enum: `bool`).
    pub ackrsp: Option<bool>,
    /// Unauthenticated Info Request flag (`uir`, range/enum: `bool`).
    pub uir: Option<bool>,
    /// More Fragments flag (`mflag`, range/enum: `bool`).
    pub mflag: Option<bool>,
    /// Fragment Number (`fn`, range/enum: `0..127`).
    pub r#fn: Option<u8>,
    /// Service ID (1=ServiceMgmt, 2=Event, 3=Command, 4=Info) (`sid`, range/enum: `1..4`).
    pub sid: Option<u8>,
    /// Operation Code (1=Req, 2=Rsp, 3=Ind, 0=Confirm) (`opcode`, range/enum: `0..3`).
    pub opcode: Option<u8>,
    /// Action ID (`aid`, range/enum: `0..1023`).
    pub aid: Option<u16>,
    /// Transaction ID (`tid`, range/enum: `0..4095`).
    pub tid: Option<u16>,
    /// Variable payload length (`paylen`, range/enum: `0..65535`).
    pub paylen: Option<u16>,
    /// Optional TLV type (`tlvtype`, range/enum: `0..255`).
    pub tlvtype: Option<u8>,
}

impl<'a> MihSpec {
    /// Applies a single parsed `mih` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("ackreq", FieldVal::Bool(v)) => self.ackreq = Some(*v),
            ("ackreq", FieldVal::Flag) => self.ackreq = Some(true),
            ("ackrsp", FieldVal::Bool(v)) => self.ackrsp = Some(*v),
            ("ackrsp", FieldVal::Flag) => self.ackrsp = Some(true),
            ("uir", FieldVal::Bool(v)) => self.uir = Some(*v),
            ("uir", FieldVal::Flag) => self.uir = Some(true),
            ("mflag", FieldVal::Bool(v)) => self.mflag = Some(*v),
            ("mflag", FieldVal::Flag) => self.mflag = Some(true),
            ("fn", FieldVal::U64(v)) => {
                self.r#fn = Some(u8::try_from(*v).map_err(|_| "fn out of range")?)
            }
            ("sid", FieldVal::U64(v)) => {
                self.sid = Some(u8::try_from(*v).map_err(|_| "sid out of range")?)
            }
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u8::try_from(*v).map_err(|_| "opcode out of range")?)
            }
            ("aid", FieldVal::U64(v)) => {
                self.aid = Some(u16::try_from(*v).map_err(|_| "aid out of range")?)
            }
            ("tid", FieldVal::U64(v)) => {
                self.tid = Some(u16::try_from(*v).map_err(|_| "tid out of range")?)
            }
            ("paylen", FieldVal::U64(v)) => {
                self.paylen = Some(u16::try_from(*v).map_err(|_| "paylen out of range")?)
            }
            ("tlvtype", FieldVal::U64(v)) => {
                self.tlvtype = Some(u8::try_from(*v).map_err(|_| "tlvtype out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
