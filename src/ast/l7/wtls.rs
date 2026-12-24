//! WAP Wireless Transport Layer Security (WTLS) (`wtls`) Abstract Syntax Tree definitions.
//!
//! Standard: OMA/WAP WTLS Specification (WAP-261-WTLS, UDP 2949/9202-9203). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// WAP Wireless Transport Layer Security (WTLS) (`wtls`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WtlsSpec {
    /// WTLS record content type (1=ChangeCipher, 2=Alert, 3=Handshake, 4=AppData) (`rectype`, range/enum: `1..4`).
    pub rectype: Option<u8>,
    /// Record header flags (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// Record payload length (`reclength`, range/enum: `0..65535`).
    pub reclength: Option<u16>,
    /// Optional record sequence number (`recseq`, range/enum: `0..65535`).
    pub recseq: Option<u16>,
    /// Cipher spec indicator (`reccipher`, range/enum: `0..255`).
    pub reccipher: Option<u8>,
    /// WTLS record payload (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> WtlsSpec {
    /// Applies a single parsed `wtls` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("rectype", FieldVal::U64(v)) => {
                self.rectype = Some(u8::try_from(*v).map_err(|_| "rectype out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("reclength", FieldVal::U64(v)) => {
                self.reclength = Some(u16::try_from(*v).map_err(|_| "reclength out of range")?);
            }
            ("recseq", FieldVal::U64(v)) => {
                self.recseq = Some(u16::try_from(*v).map_err(|_| "recseq out of range")?);
            }
            ("reccipher", FieldVal::U64(v)) => {
                self.reccipher = Some(u8::try_from(*v).map_err(|_| "reccipher out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
