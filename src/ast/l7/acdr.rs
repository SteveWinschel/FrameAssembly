//! AudioCodes Debug Recording Trace (`acdr`) Abstract Syntax Tree definitions.
//!
//! Standard: AudioCodes Debug Recording. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// AudioCodes Debug Recording Trace (`acdr`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AcdrSpec {
    /// ACDR header version octet (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// 32-bit trace timestamp (`timestamp`, range/enum: `0..4294967295`).
    pub timestamp: Option<u32>,
    /// Source module ID (`srcid`, range/enum: `0..65535`).
    pub srcid: Option<u16>,
    /// Destination module ID (`dstid`, range/enum: `0..65535`).
    pub dstid: Option<u16>,
    /// Extra Data octet (`extradata`, range/enum: `0..255`).
    pub extradata: Option<u8>,
    /// Trace Point (0=Net-&gt;DSP, 1=DSP-&gt;Net, 2=App-&gt;Net, etc.) (`tracepoint`, range/enum: `0..10`).
    pub tracepoint: Option<u8>,
    /// Media Type (0=DSP 49x, 1=RTP, 2=SIP, etc.) (`mediatype`, range/enum: `0..50`).
    pub mediatype: Option<u8>,
    /// Payload offset field (`ploffset`, range/enum: `0..65535`).
    pub ploffset: Option<u16>,
    /// Voice channel identifier (`channel`, range/enum: `0..65535`).
    pub channel: Option<u16>,
    /// Embedded DSP/RTP/SIP trace bytes (`tracebody`, range/enum: `hex bytes`).
    pub tracebody: Option<Vec<u8>>,
}

impl<'a> AcdrSpec {
    /// Applies a single parsed `acdr` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("timestamp", FieldVal::U64(v)) => {
                self.timestamp = Some(u32::try_from(*v).map_err(|_| "timestamp out of range")?)
            }
            ("srcid", FieldVal::U64(v)) => {
                self.srcid = Some(u16::try_from(*v).map_err(|_| "srcid out of range")?)
            }
            ("dstid", FieldVal::U64(v)) => {
                self.dstid = Some(u16::try_from(*v).map_err(|_| "dstid out of range")?)
            }
            ("extradata", FieldVal::U64(v)) => {
                self.extradata = Some(u8::try_from(*v).map_err(|_| "extradata out of range")?)
            }
            ("tracepoint", FieldVal::U64(v)) => {
                self.tracepoint = Some(u8::try_from(*v).map_err(|_| "tracepoint out of range")?)
            }
            ("mediatype", FieldVal::U64(v)) => {
                self.mediatype = Some(u8::try_from(*v).map_err(|_| "mediatype out of range")?)
            }
            ("ploffset", FieldVal::U64(v)) => {
                self.ploffset = Some(u16::try_from(*v).map_err(|_| "ploffset out of range")?)
            }
            ("channel", FieldVal::U64(v)) => {
                self.channel = Some(u16::try_from(*v).map_err(|_| "channel out of range")?)
            }
            ("tracebody", FieldVal::Bytes(v)) => self.tracebody = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
