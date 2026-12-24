//! Tailscale DERP Wire Protocol (TCP 3340) (`derp`) Abstract Syntax Tree definitions.

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Tailscale DERP Wire Protocol (TCP 3340) (`derp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DerpSpec {
    /// DERP frame type (`1` ServerKey, `2` ClientInfo, `4` SendPacket, `7` KeepAlive).
    pub frametype: Option<u8>,
    /// 32-byte Curve25519 DERP server/node public key.
    pub serverkey: Option<Vec<u8>>,
    /// Emit HTTP/1.1 `Upgrade: derp` handshake.
    pub upgrade: Option<bool>,
}

impl<'a> DerpSpec {
    /// Applies a single parsed `derp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("frametype", FieldVal::U64(v)) => {
                self.frametype = Some(u8::try_from(*v).map_err(|_| "frametype out of range")?)
            }
            ("serverkey", FieldVal::Bytes(v)) => self.serverkey = Some(v.clone()),
            ("upgrade", FieldVal::Bool(v)) => self.upgrade = Some(*v),
            ("upgrade", FieldVal::Flag) => self.upgrade = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
