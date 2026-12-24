//! ETSI Card Application Toolkit Transport (`cattp`) Abstract Syntax Tree definitions.
//!
//! Standard: ETSI TS 102 127 CAT-TP Transport Protocol. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ETSI Card Application Toolkit Transport (`cattp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CattpSpec {
    /// CAT-TP flags (SYN/ACK/EAK/RST/NUL) (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// Header length byte (`hlen`, range/enum: `18..255`).
    pub hlen: Option<u8>,
    /// CAT-TP source port (`csport`, range/enum: `0..65535`).
    pub csport: Option<u16>,
    /// CAT-TP destination port (`cdport`, range/enum: `0..65535`).
    pub cdport: Option<u16>,
    /// Data payload length (`datalen`, range/enum: `0..1440`).
    pub datalen: Option<u16>,
    /// Sequence number (`seqno`, range/enum: `0..65535`).
    pub seqno: Option<u16>,
    /// Acknowledgment number (`ackno`, range/enum: `0..65535`).
    pub ackno: Option<u16>,
    /// Receive window (`winsize`, range/enum: `0..65535`).
    pub winsize: Option<u16>,
    /// RFC 1071 header+data checksum (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
    /// CAT-TP APDU payload (`body`, range/enum: `0..1400B`).
    pub body: Option<Vec<u8>>,
}

impl<'a> CattpSpec {
    /// Applies a single parsed `cattp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("hlen", FieldVal::U64(v)) => {
                self.hlen = Some(u8::try_from(*v).map_err(|_| "hlen out of range")?);
            }
            ("csport", FieldVal::U64(v)) => {
                self.csport = Some(u16::try_from(*v).map_err(|_| "csport out of range")?);
            }
            ("cdport", FieldVal::U64(v)) => {
                self.cdport = Some(u16::try_from(*v).map_err(|_| "cdport out of range")?);
            }
            ("datalen", FieldVal::U64(v)) => {
                self.datalen = Some(u16::try_from(*v).map_err(|_| "datalen out of range")?);
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u16::try_from(*v).map_err(|_| "seqno out of range")?);
            }
            ("ackno", FieldVal::U64(v)) => {
                self.ackno = Some(u16::try_from(*v).map_err(|_| "ackno out of range")?);
            }
            ("winsize", FieldVal::U64(v)) => {
                self.winsize = Some(u16::try_from(*v).map_err(|_| "winsize out of range")?);
            }
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u16::try_from(*v).map_err(|_| "checksum out of range")?);
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
