//! MQTT for Sensor Networks (MQTT-SN) (`mqttsn`) Abstract Syntax Tree definitions.
//!
//! Standard: OASIS / IBM MQTT-SN Protocol Specification v1.2. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// MQTT for Sensor Networks (MQTT-SN) (`mqttsn`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MqttsnSpec<'a> {
    /// Message type (0=ADVERTISE, 1=SEARCHGW, 4=CONNECT, 12=PUBLISH, 18=SUBSCRIBE, 22=PINGREQ) (`msgtype`, range/enum: `0..254`).
    pub msgtype: Option<u8>,
    /// Gateway ID (ADVERTISE/GWINFO) (`gwid`, range/enum: `0..255`).
    pub gwid: Option<u8>,
    /// Advertise duration or Connect keep-alive seconds (`duration`, range/enum: `0..65535`).
    pub duration: Option<u16>,
    /// MQTT-SN protocol ID (1 for v1.2) (`protoid`, range/enum: `0..255`).
    pub protoid: Option<u8>,
    /// MQTT-SN flags (DUP, QoS, Retain, Will, CleanSession, TopicIdType) (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// 2-byte Topic ID (`topicid`, range/enum: `0..65535`).
    pub topicid: Option<u16>,
    /// 2-byte Message ID (`msgid`, range/enum: `0..65535`).
    pub msgid: Option<u16>,
    /// Client ID string (CONNECT) (`clientid`, range/enum: `0..23 bytes`).
    pub clientid: Option<&'a str>,
    /// Topic name string (REGISTER/SUBSCRIBE) (`topic`, range/enum: `0..128 bytes`).
    pub topic: Option<&'a str>,
    /// Return code (0=Accepted) (`returncode`, range/enum: `0..3`).
    pub returncode: Option<u8>,
}

impl<'a> MqttsnSpec<'a> {
    /// Applies a single parsed `mqttsn` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("gwid", FieldVal::U64(v)) => {
                self.gwid = Some(u8::try_from(*v).map_err(|_| "gwid out of range")?);
            }
            ("duration", FieldVal::U64(v)) => {
                self.duration = Some(u16::try_from(*v).map_err(|_| "duration out of range")?);
            }
            ("protoid", FieldVal::U64(v)) => {
                self.protoid = Some(u8::try_from(*v).map_err(|_| "protoid out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("topicid", FieldVal::U64(v)) => {
                self.topicid = Some(u16::try_from(*v).map_err(|_| "topicid out of range")?);
            }
            ("msgid", FieldVal::U64(v)) => {
                self.msgid = Some(u16::try_from(*v).map_err(|_| "msgid out of range")?);
            }
            ("clientid", FieldVal::Str(v)) => self.clientid = Some(*v),
            ("topic", FieldVal::Str(v)) => self.topic = Some(*v),
            ("returncode", FieldVal::U64(v)) => {
                self.returncode = Some(u8::try_from(*v).map_err(|_| "returncode out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
