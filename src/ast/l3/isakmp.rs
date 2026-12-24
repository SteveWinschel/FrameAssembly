//! ISAKMP / IKEv1 (`isakmp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 2408 (ISAKMP) / RFC 2409 (IKEv1). Layer: `L3` (`L3Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ISAKMP / IKEv1 (`isakmp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IsakmpSpec {
    /// Initiator cookie / SPI (`ispi`, range/enum: `8 bytes`).
    pub ispi: Option<Vec<u8>>,
    /// Responder cookie / SPI (`rspi`, range/enum: `8 bytes`).
    pub rspi: Option<Vec<u8>>,
    /// First ISAKMP payload type (0=None, 1=SA, 4=KE, 5=ID, 10=Nonce, 13=VID) (`nextpayload`, range/enum: `0..255`).
    pub nextpayload: Option<u8>,
    /// Major version nibble (1 for IKEv1/ISAKMP) (`majorver`, range/enum: `0..15`).
    pub majorver: Option<u8>,
    /// Minor version nibble (`minorver`, range/enum: `0..15`).
    pub minorver: Option<u8>,
    /// Exchange type (2=Identity Protection/Main Mode, 4=Aggressive, 5=Informational, 32=Quick) (`exchangetype`, range/enum: `0..255`).
    pub exchangetype: Option<u8>,
    /// Flags byte (bit0=Encryption, bit1=Commit, bit2=Authentication) (`flags`, range/enum: `0..7`).
    pub flags: Option<u8>,
    /// Phase 2 message identifier (`msgid`, range/enum: `0..4294967295`).
    pub msgid: Option<u32>,
    /// SA Domain of Interpretation (1=IPsec) (`doi`, range/enum: `0..4294967295`).
    pub doi: Option<u32>,
    /// SA Situation bitmask (1=IDENTITY_ONLY) (`situation`, range/enum: `0..4294967295`).
    pub situation: Option<u32>,
    /// Optional Vendor ID payload bytes (`vendorid`, range/enum: `0..64 bytes`).
    pub vendorid: Option<Vec<u8>>,
}

impl<'a> IsakmpSpec {
    /// Applies a single parsed `isakmp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ispi", FieldVal::Bytes(v)) => self.ispi = Some(v.clone()),
            ("rspi", FieldVal::Bytes(v)) => self.rspi = Some(v.clone()),
            ("nextpayload", FieldVal::U64(v)) => {
                self.nextpayload = Some(u8::try_from(*v).map_err(|_| "nextpayload out of range")?);
            }
            ("majorver", FieldVal::U64(v)) => {
                self.majorver = Some(u8::try_from(*v).map_err(|_| "majorver out of range")?);
            }
            ("minorver", FieldVal::U64(v)) => {
                self.minorver = Some(u8::try_from(*v).map_err(|_| "minorver out of range")?);
            }
            ("exchangetype", FieldVal::U64(v)) => {
                self.exchangetype =
                    Some(u8::try_from(*v).map_err(|_| "exchangetype out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("msgid", FieldVal::U64(v)) => {
                self.msgid = Some(u32::try_from(*v).map_err(|_| "msgid out of range")?);
            }
            ("doi", FieldVal::U64(v)) => {
                self.doi = Some(u32::try_from(*v).map_err(|_| "doi out of range")?);
            }
            ("situation", FieldVal::U64(v)) => {
                self.situation = Some(u32::try_from(*v).map_err(|_| "situation out of range")?);
            }
            ("vendorid", FieldVal::Bytes(v)) => self.vendorid = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
