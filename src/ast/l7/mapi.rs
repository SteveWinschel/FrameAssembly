//! Microsoft Exchange MAPI (MS-OXCRPC) (`mapi`) Abstract Syntax Tree definitions.
//!
//! Standard: MS-OXCRPC (UUID a4f1db00-ca47-1067-b31f-00dd010662da). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// Microsoft Exchange MAPI (MS-OXCRPC) (`mapi`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MapiSpec<'a> {
    /// DCE/RPC interface UUID (`ifuuid`, range/enum: `UUID`).
    pub ifuuid: Option<&'a str>,
    /// Interface version (`ifver`, range/enum: `major.minor`).
    pub ifver: Option<&'a str>,
    /// Operation number (0=EcDoConnect) (`opnum`, range/enum: `0..65535`).
    pub opnum: Option<u16>,
}

impl<'a> MapiSpec<'a> {
    /// Applies a single parsed `mapi` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ifuuid", FieldVal::Str(v)) => self.ifuuid = Some(*v),
            ("ifver", FieldVal::Str(v)) => self.ifver = Some(*v),
            ("opnum", FieldVal::U64(v)) => {
                self.opnum = Some(u16::try_from(*v).map_err(|_| "opnum out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
