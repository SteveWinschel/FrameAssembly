//! ZeroC IceP (`icep`) Abstract Syntax Tree definitions.
//!
//! Standard: ZeroC Ice Protocol Specification (IceP, TCP/UDP 4061). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;

/// ZeroC IceP (`icep`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IcepSpec<'a> {
    /// Protocol major version (`protomajor`, range/enum: `1..2`).
    pub protomajor: Option<u8>,
    /// Protocol minor version (`protominor`, range/enum: `0..255`).
    pub protominor: Option<u8>,
    /// Encoding major version (`encmajor`, range/enum: `1..2`).
    pub encmajor: Option<u8>,
    /// Encoding minor version (`encminor`, range/enum: `0..255`).
    pub encminor: Option<u8>,
    /// Message type (0=Request, 1=BatchRequest, 2=Reply, 3=ValidateConnection, 4=CloseConnection) (`msgtype`, range/enum: `0..4`).
    pub msgtype: Option<u8>,
    /// Compression status (0=uncompressed) (`compression`, range/enum: `0..2`).
    pub compression: Option<u8>,
    /// Request identifier (`reqid`, range/enum: `0..4294967295`).
    pub reqid: Option<u32>,
    /// Object identity name (`idname`, range/enum: `0..128 bytes`).
    pub idname: Option<&'a str>,
    /// Invoked RPC operation name (`operation`, range/enum: `0..128 bytes`).
    pub operation: Option<&'a str>,
    /// Ice::OperationMode (`opmode`, range/enum: `0..2`).
    pub opmode: Option<u8>,
}

impl<'a> IcepSpec<'a> {
    /// Applies a single parsed `icep` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("protomajor", FieldVal::U64(v)) => {
                self.protomajor = Some(u8::try_from(*v).map_err(|_| "protomajor out of range")?);
            }
            ("protominor", FieldVal::U64(v)) => {
                self.protominor = Some(u8::try_from(*v).map_err(|_| "protominor out of range")?);
            }
            ("encmajor", FieldVal::U64(v)) => {
                self.encmajor = Some(u8::try_from(*v).map_err(|_| "encmajor out of range")?);
            }
            ("encminor", FieldVal::U64(v)) => {
                self.encminor = Some(u8::try_from(*v).map_err(|_| "encminor out of range")?);
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("compression", FieldVal::U64(v)) => {
                self.compression = Some(u8::try_from(*v).map_err(|_| "compression out of range")?);
            }
            ("reqid", FieldVal::U64(v)) => {
                self.reqid = Some(u32::try_from(*v).map_err(|_| "reqid out of range")?);
            }
            ("idname", FieldVal::Str(v)) => self.idname = Some(*v),
            ("operation", FieldVal::Str(v)) => self.operation = Some(*v),
            ("opmode", FieldVal::U64(v)) => {
                self.opmode = Some(u8::try_from(*v).map_err(|_| "opmode out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
