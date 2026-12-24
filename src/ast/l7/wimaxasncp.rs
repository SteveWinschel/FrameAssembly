//! WiMAX ASN Control Plane (`wimaxasncp`) Abstract Syntax Tree definitions.
//!
//! Standard: WiMAX Forum NWG Stage 3. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// WiMAX ASN Control Plane (`wimaxasncp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WimaxasncpSpec {
    /// WiMAX ASNCP header version (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// 8-bit header flags (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// Function Type (1=QoS, 2=HO, 3=DataPath, 4=Context, 5=R3, 6=Paging) (`functype`, range/enum: `0..255`).
    pub functype: Option<u8>,
    /// 3-bit Operation ID (1=Request, 2=Response, 3=Ack, 4=Indication) (`opid`, range/enum: `0..7`).
    pub opid: Option<u8>,
    /// 5-bit Message Type within Function Type (`msgtype`, range/enum: `0..31`).
    pub msgtype: Option<u8>,
    /// 6-byte Mobile Station ID (MAC format) (`msid`, range/enum: `MAC`).
    pub msid: Option<[u8; 6]>,
    /// 16-bit Transaction ID (`tid`, range/enum: `0..65535`).
    pub tid: Option<u16>,
    /// Optional trailing WiMAX NWG TLVs (`tlvs`, range/enum: `hex bytes`).
    pub tlvs: Option<Vec<u8>>,
    /// Set OP ID = 1 (Request) (`req`, range/enum: `bool`).
    pub req: bool,
    /// Set OP ID = 2 (Response) (`resp`, range/enum: `bool`).
    pub resp: bool,
}

impl<'a> WimaxasncpSpec {
    /// Applies a single parsed `wimaxasncp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("functype", FieldVal::U64(v)) => {
                self.functype = Some(u8::try_from(*v).map_err(|_| "functype out of range")?)
            }
            ("opid", FieldVal::U64(v)) => {
                self.opid = Some(u8::try_from(*v).map_err(|_| "opid out of range")?)
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("msid", FieldVal::Mac(v)) => self.msid = Some(*v),
            ("tid", FieldVal::U64(v)) => {
                self.tid = Some(u16::try_from(*v).map_err(|_| "tid out of range")?)
            }
            ("tlvs", FieldVal::Bytes(v)) => self.tlvs = Some(v.clone()),
            ("req", FieldVal::Flag) => self.req = true,
            ("resp", FieldVal::Flag) => self.resp = true,
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
