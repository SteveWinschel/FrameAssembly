//! IEEE 1722 ACF LIN (`acflin`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE 1722-2016 §9.4.4. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// IEEE 1722 ACF LIN (`acflin`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AcflinSpec {
    /// AVTP 64-bit Stream ID (`streamid`, range/enum: `0..18446744073709551615`).
    pub streamid: Option<u64>,
    /// NTSCF sequence number (`seqnum`, range/enum: `0..255`).
    pub seqnum: Option<u8>,
    /// ACF logical bus identifier (`busid`, range/enum: `0..31`).
    pub busid: Option<u8>,
    /// ACF 64-bit message timestamp (`msgts`, range/enum: `0..18446744073709551615`).
    pub msgts: Option<u64>,
    /// Bus message payload bytes (`busdata`, range/enum: `0..1440B`).
    pub busdata: Option<Vec<u8>>,
    /// Protected LIN frame identifier (`linid`, range/enum: `0..63`).
    pub linid: Option<u8>,
}

impl<'a> AcflinSpec {
    /// Applies a single parsed `acflin` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("streamid", FieldVal::U64(v)) => self.streamid = Some(*v),
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u8::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            ("busid", FieldVal::U64(v)) => {
                self.busid = Some(u8::try_from(*v).map_err(|_| "busid out of range")?);
            }
            ("msgts", FieldVal::U64(v)) => self.msgts = Some(*v),
            ("busdata", FieldVal::Bytes(v)) => self.busdata = Some(v.clone()),
            ("linid", FieldVal::U64(v)) => {
                self.linid = Some(u8::try_from(*v).map_err(|_| "linid out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
