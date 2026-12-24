//! RFC 9298 / RFC 9484 / RFC 9297 MASQUE CONNECT-UDP/IP proxy encapsulation (`masque`) Abstract Syntax Tree definitions.

use crate::ast::field_bag::FieldVal;

/// RFC 9298 / RFC 9484 / RFC 9297 MASQUE CONNECT-UDP/IP proxy encapsulation (`masque`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MasqueSpec<'a> {
    /// Proxy mode (`"udp"` or `"ip"`, default `"udp"`).
    pub mode: Option<&'a str>,
    /// URI template target host (default `"192.0.2.1"`).
    pub target: Option<&'a str>,
    /// URI template target port (default `443`).
    pub targetport: Option<u16>,
    /// HTTP Host header (default `"proxy.example"`).
    pub hosthdr: Option<&'a str>,
    /// RFC 9297 UDP HTTP Datagram Context ID (default `0`).
    pub contextid: Option<u64>,
    /// RFC 9297 Capsule Type byte (default `0`).
    pub capsule: Option<u8>,
}

impl<'a> MasqueSpec<'a> {
    /// Applies a single parsed `masque` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("mode", FieldVal::Str(v)) => self.mode = Some(*v),
            ("target", FieldVal::Str(v)) => self.target = Some(*v),
            ("targetport", FieldVal::U64(v)) => {
                self.targetport = Some(u16::try_from(*v).map_err(|_| "targetport out of range")?)
            }
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("contextid", FieldVal::U64(v)) => self.contextid = Some(*v),
            ("capsule", FieldVal::U64(v)) => {
                self.capsule = Some(u8::try_from(*v).map_err(|_| "capsule out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
