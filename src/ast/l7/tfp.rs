//! Tinkerforge Low-Level Protocol (TFP) (`tfp`) Abstract Syntax Tree definitions.
//!
//! Standard: Tinkerforge Brick Daemon TCP/IP Protocol (TCP 4223). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Tinkerforge Low-Level Protocol (TFP) (`tfp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TfpSpec {
    /// Base58-decoded 32-bit Brick/Bricklet UID (0=broadcast) (`tfpuid`, range/enum: `0..4294967295`).
    pub tfpuid: Option<u32>,
    /// Total packet length byte (`tfplen`, range/enum: `8..80`).
    pub tfplen: Option<u8>,
    /// Function ID (254=enumerate, 253=enumerate callback) (`fid`, range/enum: `0..255`).
    pub fid: Option<u8>,
    /// 4-bit sequence number (`tfpseq`, range/enum: `0..15`).
    pub tfpseq: Option<u8>,
    /// Set response-expected (R) bit (`respexp`, range/enum: `bool`).
    pub respexp: bool,
    /// Set authentication (A) bit (`authbit`, range/enum: `bool`).
    pub authbit: bool,
    /// 2-bit other-options field (`oooptions`, range/enum: `0..3`).
    pub oooptions: Option<u8>,
    /// 2-bit error code (0=OK, 1=InvalidParam, 2=FunctionNotSupported) (`errcode`, range/enum: `0..3`).
    pub errcode: Option<u8>,
    /// 6-bit reserved field (`futureuse`, range/enum: `0..63`).
    pub futureuse: Option<u8>,
    /// Function payload bytes (`bodyhex`, range/enum: `max 64 bytes`).
    pub bodyhex: Option<Vec<u8>>,
}

impl<'a> TfpSpec {
    /// Applies a single parsed `tfp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("tfpuid", FieldVal::U64(v)) => {
                self.tfpuid = Some(u32::try_from(*v).map_err(|_| "tfpuid out of range")?)
            }
            ("tfplen", FieldVal::U64(v)) => {
                self.tfplen = Some(u8::try_from(*v).map_err(|_| "tfplen out of range")?)
            }
            ("fid", FieldVal::U64(v)) => {
                self.fid = Some(u8::try_from(*v).map_err(|_| "fid out of range")?)
            }
            ("tfpseq", FieldVal::U64(v)) => {
                self.tfpseq = Some(u8::try_from(*v).map_err(|_| "tfpseq out of range")?)
            }
            ("respexp", FieldVal::Flag) => self.respexp = true,
            ("authbit", FieldVal::Flag) => self.authbit = true,
            ("oooptions", FieldVal::U64(v)) => {
                self.oooptions = Some(u8::try_from(*v).map_err(|_| "oooptions out of range")?)
            }
            ("errcode", FieldVal::U64(v)) => {
                self.errcode = Some(u8::try_from(*v).map_err(|_| "errcode out of range")?)
            }
            ("futureuse", FieldVal::U64(v)) => {
                self.futureuse = Some(u8::try_from(*v).map_err(|_| "futureuse out of range")?)
            }
            ("bodyhex", FieldVal::Bytes(v)) => self.bodyhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
