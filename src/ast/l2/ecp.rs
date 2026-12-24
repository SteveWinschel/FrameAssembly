//! IEEE 802.1Qbg Edge Control Protocol (ECP) (`ecp`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE 802.1Qbg-2012. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// IEEE 802.1Qbg Edge Control Protocol (ECP) (`ecp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EcpSpec {
    /// ECP version (1) (`version`, range/enum: `0..15`).
    pub version: Option<u8>,
    /// Operation (0=Request, 1=Ack) (`op`, range/enum: `0..1`).
    pub op: Option<u8>,
    /// ULP Subtype (1=VDP, 2=S-Channel) (`subtype`, range/enum: `0..65535`).
    pub subtype: Option<u16>,
    /// 16-bit sequence number (`seqnum`, range/enum: `0..65535`).
    pub seqnum: Option<u16>,
    /// Shorthand for op=0 (`req`, range/enum: `bool`).
    pub req: Option<bool>,
    /// Shorthand for op=1 (`ackflag`, range/enum: `bool`).
    pub ackflag: Option<bool>,
    /// Shorthand for subtype=1 (`vdp`, range/enum: `bool`).
    pub vdp: Option<bool>,
    /// Shorthand for subtype=2 (`schan`, range/enum: `bool`).
    pub schan: Option<bool>,
    /// Optional VDP TLV type (`tlvtype`, range/enum: `0..127`).
    pub tlvtype: Option<u8>,
    /// Optional VDP TLV length (`tlvlen`, range/enum: `0..511`).
    pub tlvlen: Option<u16>,
}

impl<'a> EcpSpec {
    /// Applies a single parsed `ecp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("op", FieldVal::U64(v)) => {
                self.op = Some(u8::try_from(*v).map_err(|_| "op out of range")?)
            }
            ("subtype", FieldVal::U64(v)) => {
                self.subtype = Some(u16::try_from(*v).map_err(|_| "subtype out of range")?)
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u16::try_from(*v).map_err(|_| "seqnum out of range")?)
            }
            ("req", FieldVal::Bool(v)) => self.req = Some(*v),
            ("req", FieldVal::Flag) => self.req = Some(true),
            ("ackflag", FieldVal::Bool(v)) => self.ackflag = Some(*v),
            ("ackflag", FieldVal::Flag) => self.ackflag = Some(true),
            ("vdp", FieldVal::Bool(v)) => self.vdp = Some(*v),
            ("vdp", FieldVal::Flag) => self.vdp = Some(true),
            ("schan", FieldVal::Bool(v)) => self.schan = Some(*v),
            ("schan", FieldVal::Flag) => self.schan = Some(true),
            ("tlvtype", FieldVal::U64(v)) => {
                self.tlvtype = Some(u8::try_from(*v).map_err(|_| "tlvtype out of range")?)
            }
            ("tlvlen", FieldVal::U64(v)) => {
                self.tlvlen = Some(u16::try_from(*v).map_err(|_| "tlvlen out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
