//! Kermit File Transfer Protocol (`kermit`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 2839 / Columbia Kermit Spec (<https://www.kermitproject.org/kproto.pdf>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Kermit File Transfer Protocol (`kermit`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KermitSpec<'a> {
    /// Start-of-packet MARK byte (SOH 0x01) (`mark`, range/enum: `0..=255`).
    pub mark: Option<u8>,
    /// Encoded length byte (char(n+32)) (`pktlen`, range/enum: `3..=94`).
    pub pktlen: Option<u8>,
    /// Sequence number mod 64 (char(n+32)) (`seqno`, range/enum: `0..=63`).
    pub seqno: Option<u8>,
    /// Kermit packet type character (`pkttype`, range/enum: `S|Y|N|F|D|Z|B|E|R|C|I|X`).
    pub pkttype: Option<&'a str>,
    /// MAXL parameter for S-packet (`maxl`, range/enum: `10..=94`).
    pub maxl: Option<u8>,
    /// Timeout seconds (`timeo`, range/enum: `0..=94`).
    pub timeo: Option<u8>,
    /// Padding count (`npad`, range/enum: `0..=94`).
    pub npad: Option<u8>,
    /// End-of-line character (`eol`, range/enum: `0..=127`).
    pub eol: Option<u8>,
    /// Packet DATA payload (`data`, range/enum: `0..90 bytes`).
    pub data: Option<&'a str>,
    /// 1/2/3-byte block check (`check`, range/enum: `ASCII`).
    pub check: Option<&'a str>,
}

impl<'a> KermitSpec<'a> {
    /// Applies a single parsed `kermit` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("mark", FieldVal::U64(v)) => {
                self.mark = Some(u8::try_from(*v).map_err(|_| "mark out of range")?);
            }
            ("pktlen", FieldVal::U64(v)) => {
                self.pktlen = Some(u8::try_from(*v).map_err(|_| "pktlen out of range")?);
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u8::try_from(*v).map_err(|_| "seqno out of range")?);
            }
            ("pkttype", FieldVal::Str(v)) => self.pkttype = Some(*v),
            ("maxl", FieldVal::U64(v)) => {
                self.maxl = Some(u8::try_from(*v).map_err(|_| "maxl out of range")?);
            }
            ("timeo", FieldVal::U64(v)) => {
                self.timeo = Some(u8::try_from(*v).map_err(|_| "timeo out of range")?);
            }
            ("npad", FieldVal::U64(v)) => {
                self.npad = Some(u8::try_from(*v).map_err(|_| "npad out of range")?);
            }
            ("eol", FieldVal::U64(v)) => {
                self.eol = Some(u8::try_from(*v).map_err(|_| "eol out of range")?);
            }
            ("data", FieldVal::Str(v)) => self.data = Some(*v),
            ("check", FieldVal::Str(v)) => self.check = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
