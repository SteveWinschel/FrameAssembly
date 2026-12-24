//! Data Link SWitching (`dlsw`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1795 / RFC 2166 (DLSw v1/v2). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;

/// Data Link SWitching (`dlsw`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DlswSpec {
    /// DLSw version ('49'=v1 RFC 1795, '50'=v2 RFC 2166, 'dlsw.version'). (`version`, range/enum: `49..=50`).
    pub version: Option<u8>,
    /// Header length ('72' TCP control/info, '16' UDP, 'dlsw.header_length'). (`hdrlen`, range/enum: `16|72`).
    pub hdrlen: Option<u8>,
    /// Remote DLC correlator ('dlsw.remote_dlc'). (`remotedlc`, range/enum: `0..=0xffffffff`).
    pub remotedlc: Option<u32>,
    /// Remote DLC port ID ('dlsw.remote_dlc_pid'). (`remotedlcpid`, range/enum: `0..=0xffffffff`).
    pub remotedlcpid: Option<u32>,
    /// SSP message type ('dlsw.message_type'). (`msgtype`, range/enum: `0..=255`).
    pub msgtype: Option<u8>,
    /// Flow control byte ('dlsw.flow_ctrl_byte'). (`flowctrl`, range/enum: `0..=255`).
    pub flowctrl: Option<u8>,
    /// Protocol ID ('dlsw.protocol_id'). (`protoid`, range/enum: `0..=255`).
    pub protoid: Option<u8>,
    /// Header number ('dlsw.header_number'). (`hdrnum`, range/enum: `0..=255`).
    pub hdrnum: Option<u8>,
    /// Largest frame size code ('dlsw.largest_frame_size'). (`largestframe`, range/enum: `0..=255`).
    pub largestframe: Option<u8>,
    /// SSP flags ('0x80'=Explorer, 'dlsw.flags'). (`sspflags`, range/enum: `0..=255`).
    pub sspflags: Option<u8>,
    /// Circuit priority ('dlsw.circuit_priority'). (`priority`, range/enum: `0..=7`).
    pub priority: Option<u8>,
    /// Target MAC address ('dlsw.target_mac_address'). (`targetmac`, range/enum: `MAC`).
    pub targetmac: Option<[u8; 6]>,
    /// Origin MAC address ('dlsw.origin_mac_address'). (`originmac`, range/enum: `MAC`).
    pub originmac: Option<[u8; 6]>,
    /// Origin link SAP ('dlsw.origin_link_sap'). (`originsap`, range/enum: `0..=255`).
    pub originsap: Option<u8>,
    /// Target link SAP ('dlsw.target_link_sap'). (`targetsap`, range/enum: `0..=255`).
    pub targetsap: Option<u8>,
}

impl<'a> DlswSpec {
    /// Applies a single parsed `dlsw` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("hdrlen", FieldVal::U64(v)) => {
                self.hdrlen = Some(u8::try_from(*v).map_err(|_| "hdrlen out of range")?)
            }
            ("remotedlc", FieldVal::U64(v)) => {
                self.remotedlc = Some(u32::try_from(*v).map_err(|_| "remotedlc out of range")?)
            }
            ("remotedlcpid", FieldVal::U64(v)) => {
                self.remotedlcpid =
                    Some(u32::try_from(*v).map_err(|_| "remotedlcpid out of range")?)
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("flowctrl", FieldVal::U64(v)) => {
                self.flowctrl = Some(u8::try_from(*v).map_err(|_| "flowctrl out of range")?)
            }
            ("protoid", FieldVal::U64(v)) => {
                self.protoid = Some(u8::try_from(*v).map_err(|_| "protoid out of range")?)
            }
            ("hdrnum", FieldVal::U64(v)) => {
                self.hdrnum = Some(u8::try_from(*v).map_err(|_| "hdrnum out of range")?)
            }
            ("largestframe", FieldVal::U64(v)) => {
                self.largestframe = Some(u8::try_from(*v).map_err(|_| "largestframe out of range")?)
            }
            ("sspflags", FieldVal::U64(v)) => {
                self.sspflags = Some(u8::try_from(*v).map_err(|_| "sspflags out of range")?)
            }
            ("priority", FieldVal::U64(v)) => {
                self.priority = Some(u8::try_from(*v).map_err(|_| "priority out of range")?)
            }
            ("targetmac", FieldVal::Mac(v)) => self.targetmac = Some(*v),
            ("originmac", FieldVal::Mac(v)) => self.originmac = Some(*v),
            ("originsap", FieldVal::U64(v)) => {
                self.originsap = Some(u8::try_from(*v).map_err(|_| "originsap out of range")?)
            }
            ("targetsap", FieldVal::U64(v)) => {
                self.targetsap = Some(u8::try_from(*v).map_err(|_| "targetsap out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
