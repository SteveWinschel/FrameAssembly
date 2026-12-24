//! DCOM ISystemActivator Resolver (`isystemactivator`) Abstract Syntax Tree definitions.
//!
//! Standard: MS-DCOM (ISystemActivator IID 000001a0-0000-0000-c000-000000000046). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// DCOM ISystemActivator Resolver (`isystemactivator`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IsystemactivatorSpec<'a> {
    /// DCE/RPC interface UUID (`ifuuid`, range/enum: `UUID`).
    pub ifuuid: Option<&'a str>,
    /// Interface version (`ifver`, range/enum: `major.minor`).
    pub ifver: Option<&'a str>,
    /// Operation number (`opnum`, range/enum: `0..65535`).
    pub opnum: Option<u16>,
}

impl<'a> IsystemactivatorSpec<'a> {
    /// Applies a single parsed `isystemactivator` modifier onto this specification.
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
