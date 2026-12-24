//! Digital Object Identifier Resolution Protocol (`doirp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 3652 Handle System / DONA DO-IRP (UDP/TCP 2641). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Digital Object Identifier Resolution Protocol (`doirp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DoirpSpec {
    /// Envelope major version (`majver`, range/enum: `2..3`).
    pub majver: Option<u8>,
    /// Envelope minor version (`minver`, range/enum: `0..1`).
    pub minver: Option<u8>,
    /// Envelope flags (compressed/encrypted/truncated) (`msgflags`, range/enum: `0..65535`).
    pub msgflags: Option<u16>,
    /// Session identifier (`sessionid`, range/enum: `0..4294967295`).
    pub sessionid: Option<u32>,
    /// Request correlation ID (`reqid`, range/enum: `0..4294967295`).
    pub reqid: Option<u32>,
    /// UDP fragmentation sequence number (`seqno`, range/enum: `0..4294967295`).
    pub seqno: Option<u32>,
    /// Message header + body length (`msglen`, range/enum: `24..65535`).
    pub msglen: Option<u32>,
    /// Operation code (1=OC_RESOLUTION) (`opcode`, range/enum: `0..65535`).
    pub opcode: Option<u32>,
    /// Response status code (`respcode`, range/enum: `0..65535`).
    pub respcode: Option<u32>,
    /// Operation flags (`opflag`, range/enum: `0..4294967295`).
    pub opflag: Option<u32>,
    /// Site info serial version (`siteinfover`, range/enum: `0..4294967295`).
    pub siteinfover: Option<u32>,
    /// Handle resolution body (`body`, range/enum: `0..1400B`).
    pub body: Option<Vec<u8>>,
}

impl<'a> DoirpSpec {
    /// Applies a single parsed `doirp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("majver", FieldVal::U64(v)) => {
                self.majver = Some(u8::try_from(*v).map_err(|_| "majver out of range")?);
            }
            ("minver", FieldVal::U64(v)) => {
                self.minver = Some(u8::try_from(*v).map_err(|_| "minver out of range")?);
            }
            ("msgflags", FieldVal::U64(v)) => {
                self.msgflags = Some(u16::try_from(*v).map_err(|_| "msgflags out of range")?);
            }
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u32::try_from(*v).map_err(|_| "sessionid out of range")?);
            }
            ("reqid", FieldVal::U64(v)) => {
                self.reqid = Some(u32::try_from(*v).map_err(|_| "reqid out of range")?);
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u32::try_from(*v).map_err(|_| "seqno out of range")?);
            }
            ("msglen", FieldVal::U64(v)) => {
                self.msglen = Some(u32::try_from(*v).map_err(|_| "msglen out of range")?);
            }
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u32::try_from(*v).map_err(|_| "opcode out of range")?);
            }
            ("respcode", FieldVal::U64(v)) => {
                self.respcode = Some(u32::try_from(*v).map_err(|_| "respcode out of range")?);
            }
            ("opflag", FieldVal::U64(v)) => {
                self.opflag = Some(u32::try_from(*v).map_err(|_| "opflag out of range")?);
            }
            ("siteinfover", FieldVal::U64(v)) => {
                self.siteinfover = Some(u32::try_from(*v).map_err(|_| "siteinfover out of range")?);
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
