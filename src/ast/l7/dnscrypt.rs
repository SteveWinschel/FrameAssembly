//! DNSCrypt v2 Protocol (`dnscrypt`) Abstract Syntax Tree definitions.
//!
//! Standard: DNSCrypt v2 Specification (<https://dnscrypt.info/protocol/>). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// DNSCrypt v2 Protocol (`dnscrypt`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DnscryptSpec {
    /// 8-byte client query magic (non-QUIC) (`magic`, range/enum: `8 bytes`).
    pub magic: Option<Vec<u8>>,
    /// Client ephemeral X25519 public key (`clientpk`, range/enum: `32 bytes`).
    pub clientpk: Option<Vec<u8>>,
    /// Half-nonce (padded to 24B) (`nonce`, range/enum: `12 bytes`).
    pub nonce: Option<Vec<u8>>,
    /// Encrypted DNS query box (`boxdata`, range/enum: `0..4096 bytes`).
    pub boxdata: Option<Vec<u8>>,
    /// Cert ES-version (1=XSalsa20, 2=XChaCha20) (`esversion`, range/enum: `1..=2`).
    pub esversion: Option<u16>,
    /// Cert serial number (`serialno`, range/enum: `0..2^32-1`).
    pub serialno: Option<u32>,
}

impl<'a> DnscryptSpec {
    /// Applies a single parsed `dnscrypt` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("magic", FieldVal::Bytes(v)) => self.magic = Some(v.clone()),
            ("clientpk", FieldVal::Bytes(v)) => self.clientpk = Some(v.clone()),
            ("nonce", FieldVal::Bytes(v)) => self.nonce = Some(v.clone()),
            ("boxdata", FieldVal::Bytes(v)) => self.boxdata = Some(v.clone()),
            ("esversion", FieldVal::U64(v)) => {
                self.esversion = Some(u16::try_from(*v).map_err(|_| "esversion out of range")?);
            }
            ("serialno", FieldVal::U64(v)) => {
                self.serialno = Some(u32::try_from(*v).map_err(|_| "serialno out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
