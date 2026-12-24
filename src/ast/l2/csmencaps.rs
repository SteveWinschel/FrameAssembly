//! Mindspeed CSM Encapsulation Protocol (`csmencaps`) Abstract Syntax Tree definitions.
//!
//! Standard: Mindspeed CSM_ENCAPS VoIP DSP Control (EtherType 0x889B). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Mindspeed CSM Encapsulation Protocol (`csmencaps`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CsmencapsSpec {
    /// CSM command opcode (`opcode`, range/enum: `0..65535`).
    pub opcode: Option<u16>,
    /// Sequence number (`seqnum`, range/enum: `0..255`).
    pub seqnum: Option<u8>,
    /// Control flags (ack/suppress/endian) (`ctrl`, range/enum: `0..255`).
    pub ctrl: Option<u8>,
    /// Voice channel identifier (`channel`, range/enum: `0..65535`).
    pub channel: Option<u16>,
    /// Parameter index (`index`, range/enum: `0..65535`).
    pub index: Option<u16>,
    /// Parameter byte length (`length`, range/enum: `0..255`).
    pub length: Option<u8>,
    /// Message class (`classid`, range/enum: `0..255`).
    pub classid: Option<u8>,
    /// Message type (`typeid`, range/enum: `0..255`).
    pub typeid: Option<u8>,
    /// DSP control payload (`data`, range/enum: `0..1400B`).
    pub data: Option<Vec<u8>>,
}

impl<'a> CsmencapsSpec {
    /// Applies a single parsed `csmencaps` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u16::try_from(*v).map_err(|_| "opcode out of range")?);
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u8::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            ("ctrl", FieldVal::U64(v)) => {
                self.ctrl = Some(u8::try_from(*v).map_err(|_| "ctrl out of range")?);
            }
            ("channel", FieldVal::U64(v)) => {
                self.channel = Some(u16::try_from(*v).map_err(|_| "channel out of range")?);
            }
            ("index", FieldVal::U64(v)) => {
                self.index = Some(u16::try_from(*v).map_err(|_| "index out of range")?);
            }
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u8::try_from(*v).map_err(|_| "length out of range")?);
            }
            ("classid", FieldVal::U64(v)) => {
                self.classid = Some(u8::try_from(*v).map_err(|_| "classid out of range")?);
            }
            ("typeid", FieldVal::U64(v)) => {
                self.typeid = Some(u8::try_from(*v).map_err(|_| "typeid out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
