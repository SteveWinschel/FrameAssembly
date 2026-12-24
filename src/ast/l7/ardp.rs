//! AllJoyn Reliable Datagram Protocol (ARDP) (`ardp`) Abstract Syntax Tree definitions.
//!
//! Standard: AllSeen Alliance AllJoyn ARDP Spec (UDP/TCP 9955). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;

/// AllJoyn Reliable Datagram Protocol (ARDP) (`ardp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ArdpSpec {
    /// ARDP control flags byte (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// SYN control bit (`synflag`, range/enum: `bool`).
    pub synflag: Option<bool>,
    /// ACK control bit (`ackflag`, range/enum: `bool`).
    pub ackflag: Option<bool>,
    /// EAK extended ack bit (`eakflag`, range/enum: `bool`).
    pub eakflag: Option<bool>,
    /// RST reset bit (`rstflag`, range/enum: `bool`).
    pub rstflag: Option<bool>,
    /// NUL keepalive bit (`nulflag`, range/enum: `bool`).
    pub nulflag: Option<bool>,
    /// Header length (`hdrlen`, range/enum: `1..255`).
    pub hdrlen: Option<u8>,
    /// Data length (`datalen`, range/enum: `0..65535`).
    pub datalen: Option<u16>,
    /// Sequence number (`seqno`, range/enum: `0..4294967295`).
    pub seqno: Option<u32>,
    /// Acknowledgment number (`ackno`, range/enum: `0..4294967295`).
    pub ackno: Option<u32>,
    /// ARDP datagram TTL (`ttlval`, range/enum: `0..4294967295`).
    pub ttlval: Option<u32>,
    /// Flow-control buffer window (`fcsbuf`, range/enum: `0..65535`).
    pub fcsbuf: Option<u16>,
}

impl<'a> ArdpSpec {
    /// Applies a single parsed `ardp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("synflag", FieldVal::Bool(v)) => self.synflag = Some(*v),
            ("synflag", FieldVal::Flag) => self.synflag = Some(true),
            ("ackflag", FieldVal::Bool(v)) => self.ackflag = Some(*v),
            ("ackflag", FieldVal::Flag) => self.ackflag = Some(true),
            ("eakflag", FieldVal::Bool(v)) => self.eakflag = Some(*v),
            ("eakflag", FieldVal::Flag) => self.eakflag = Some(true),
            ("rstflag", FieldVal::Bool(v)) => self.rstflag = Some(*v),
            ("rstflag", FieldVal::Flag) => self.rstflag = Some(true),
            ("nulflag", FieldVal::Bool(v)) => self.nulflag = Some(*v),
            ("nulflag", FieldVal::Flag) => self.nulflag = Some(true),
            ("hdrlen", FieldVal::U64(v)) => {
                self.hdrlen = Some(u8::try_from(*v).map_err(|_| "hdrlen out of range")?)
            }
            ("datalen", FieldVal::U64(v)) => {
                self.datalen = Some(u16::try_from(*v).map_err(|_| "datalen out of range")?)
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u32::try_from(*v).map_err(|_| "seqno out of range")?)
            }
            ("ackno", FieldVal::U64(v)) => {
                self.ackno = Some(u32::try_from(*v).map_err(|_| "ackno out of range")?)
            }
            ("ttlval", FieldVal::U64(v)) => {
                self.ttlval = Some(u32::try_from(*v).map_err(|_| "ttlval out of range")?)
            }
            ("fcsbuf", FieldVal::U64(v)) => {
                self.fcsbuf = Some(u16::try_from(*v).map_err(|_| "fcsbuf out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
