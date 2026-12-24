//! Cisco FabricPath (CFP) (`cfp`) Abstract Syntax Tree definitions.
//!
//! Standard: Cisco FabricPath Frame Format (0x8903). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// Cisco FabricPath (CFP) (`cfp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CfpSpec {
    /// 10-bit Forwarding Tag (`ftag`, range/enum: `0..1023`).
    pub ftag: Option<u16>,
    /// 6-bit FabricPath TTL (`fpttl`, range/enum: `0..63`).
    pub fpttl: Option<u8>,
    /// 12-bit Source Switch ID (`srcswitch`, range/enum: `0..4095`).
    pub srcswitch: Option<u16>,
    /// 12-bit Destination Switch ID (`dstswitch`, range/enum: `0..4095`).
    pub dstswitch: Option<u16>,
    /// Source Sub-Switch ID (`srcsub`, range/enum: `0..255`).
    pub srcsub: Option<u8>,
    /// Destination Sub-Switch ID (`dstsub`, range/enum: `0..255`).
    pub dstsub: Option<u8>,
    /// Source Local ID (`srclid`, range/enum: `0..65535`).
    pub srclid: Option<u16>,
    /// Destination Local ID (`dstlid`, range/enum: `0..65535`).
    pub dstlid: Option<u16>,
    /// Out-of-Order delivery allowed bit (`ooo`, range/enum: `bool`).
    pub ooo: Option<bool>,
    /// Do-not-Learn bit (`dl`, range/enum: `bool`).
    pub dl: Option<bool>,
    /// Inner Ethernet source MAC (`innersrcmac`, range/enum: `MAC`).
    pub innersrcmac: Option<[u8; 6]>,
    /// Inner Ethernet destination MAC (`innerdstmac`, range/enum: `MAC`).
    pub innerdstmac: Option<[u8; 6]>,
    /// Inner Ethernet EtherType (`innerethertype`, range/enum: `0..65535`).
    pub innerethertype: Option<u16>,
}

impl<'a> CfpSpec {
    /// Applies a single parsed `cfp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ftag", FieldVal::U64(v)) => {
                self.ftag = Some(u16::try_from(*v).map_err(|_| "ftag out of range")?)
            }
            ("fpttl", FieldVal::U64(v)) => {
                self.fpttl = Some(u8::try_from(*v).map_err(|_| "fpttl out of range")?)
            }
            ("srcswitch", FieldVal::U64(v)) => {
                self.srcswitch = Some(u16::try_from(*v).map_err(|_| "srcswitch out of range")?)
            }
            ("dstswitch", FieldVal::U64(v)) => {
                self.dstswitch = Some(u16::try_from(*v).map_err(|_| "dstswitch out of range")?)
            }
            ("srcsub", FieldVal::U64(v)) => {
                self.srcsub = Some(u8::try_from(*v).map_err(|_| "srcsub out of range")?)
            }
            ("dstsub", FieldVal::U64(v)) => {
                self.dstsub = Some(u8::try_from(*v).map_err(|_| "dstsub out of range")?)
            }
            ("srclid", FieldVal::U64(v)) => {
                self.srclid = Some(u16::try_from(*v).map_err(|_| "srclid out of range")?)
            }
            ("dstlid", FieldVal::U64(v)) => {
                self.dstlid = Some(u16::try_from(*v).map_err(|_| "dstlid out of range")?)
            }
            ("ooo", FieldVal::Bool(v)) => self.ooo = Some(*v),
            ("ooo", FieldVal::Flag) => self.ooo = Some(true),
            ("dl", FieldVal::Bool(v)) => self.dl = Some(*v),
            ("dl", FieldVal::Flag) => self.dl = Some(true),
            ("innersrcmac", FieldVal::Mac(v)) => self.innersrcmac = Some(*v),
            ("innerdstmac", FieldVal::Mac(v)) => self.innerdstmac = Some(*v),
            ("innerethertype", FieldVal::U64(v)) => {
                self.innerethertype =
                    Some(u16::try_from(*v).map_err(|_| "innerethertype out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
