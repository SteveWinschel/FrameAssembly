//! Ethereum Node Discovery v5 (discv5) (`ethdiscv5`) Abstract Syntax Tree definitions.
//!
//! Standard: Ethereum devp2p discv5.1 Spec (<https://github.com/ethereum/devp2p/blob/master/discv5/discv5-wire.md>). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Ethereum Node Discovery v5 (discv5) (`ethdiscv5`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ethdiscv5Spec<'a> {
    /// 16-byte masking IV (`maskingiv`, range/enum: `16 bytes`).
    pub maskingiv: Option<Vec<u8>>,
    /// 6-byte protocol identifier (`protocolid`, range/enum: `discv5`).
    pub protocolid: Option<&'a str>,
    /// Protocol version (0x0001) (`version`, range/enum: `1..=1`).
    pub version: Option<u16>,
    /// 0=ordinary, 1=WHOAREYOU, 2=handshake (`flag`, range/enum: `0..=2`).
    pub flag: Option<u8>,
    /// AES-GCM 12-byte nonce (`nonce`, range/enum: `12 bytes`).
    pub nonce: Option<Vec<u8>>,
    /// authdata byte length (`authsize`, range/enum: `0..=1024`).
    pub authsize: Option<u16>,
    /// Header authdata (`authdata`, range/enum: `0..1024 bytes`).
    pub authdata: Option<Vec<u8>>,
    /// Encrypted message bytes (`msgdata`, range/enum: `0..1200 bytes`).
    pub msgdata: Option<Vec<u8>>,
}

impl<'a> Ethdiscv5Spec<'a> {
    /// Applies a single parsed `ethdiscv5` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("maskingiv", FieldVal::Bytes(v)) => self.maskingiv = Some(v.clone()),
            ("protocolid", FieldVal::Str(v)) => self.protocolid = Some(*v),
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u16::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("flag", FieldVal::U64(v)) => {
                self.flag = Some(u8::try_from(*v).map_err(|_| "flag out of range")?);
            }
            ("nonce", FieldVal::Bytes(v)) => self.nonce = Some(v.clone()),
            ("authsize", FieldVal::U64(v)) => {
                self.authsize = Some(u16::try_from(*v).map_err(|_| "authsize out of range")?);
            }
            ("authdata", FieldVal::Bytes(v)) => self.authdata = Some(v.clone()),
            ("msgdata", FieldVal::Bytes(v)) => self.msgdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
