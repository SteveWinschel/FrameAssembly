//! IDPR Control Message Transport Protocol (`idprcmtp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1479 (IANA 38). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;

/// IDPR Control Message Transport Protocol (`idprcmtp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IdprcmtpSpec {
    /// CMTP version (1) (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// Control transport message type (`mtype`, range/enum: `0..255`).
    pub mtype: Option<u8>,
    /// CMTP message length (`msglen`, range/enum: `12..65535`).
    pub msglen: Option<u16>,
    /// Control sequence number (`seqnum`, range/enum: `0..4294967295`).
    pub seqnum: Option<u32>,
    /// Control acknowledgment number (`acknum32`, range/enum: `0..4294967295`).
    pub acknum32: Option<u32>,
}

impl<'a> IdprcmtpSpec {
    /// Applies a single parsed `idprcmtp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("mtype", FieldVal::U64(v)) => {
                self.mtype = Some(u8::try_from(*v).map_err(|_| "mtype out of range")?);
            }
            ("msglen", FieldVal::U64(v)) => {
                self.msglen = Some(u16::try_from(*v).map_err(|_| "msglen out of range")?);
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u32::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            ("acknum32", FieldVal::U64(v)) => {
                self.acknum32 = Some(u32::try_from(*v).map_err(|_| "acknum32 out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
