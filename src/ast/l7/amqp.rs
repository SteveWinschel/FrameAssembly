//! Advanced Message Queuing Protocol (AMQP 0-9-1 and AMQP 1.0) AST definitions.
//!
//! This module defines [`AmqpSpec`], the zero-copy AST representation of an AMQP 0-9-1 or
//! AMQP 1.0 wire frame over TCP port 5672 (or 5671 for AMQPS). For AMQP 0-9-1, a session begins
//! with the 8-byte protocol header `AMQP\x00\x00\x09\x01`, followed by frames consisting of a
//! 1-byte Frame Type (`1` Method, `2` Content Header, `3` Content Body, `8` Heartbeat), a 16-bit
//! Channel number, a 32-bit Payload Size, the class/method arguments, and a trailing `0xCE`
//! frame-end octet. Setting `version 1` selects AMQP 1.0 (`AMQP\x00\x01\x00\x00` or the 8-byte
//! empty heartbeat frame `[0, 0, 0, 8, 2, 0, 0, 0]`).
//! Canonical FrameAssembly `.frasm` syntax models AMQP frames via
//! `amqp [version <u8>] [protocolheader | connectionstart | channelopen | basicpublish | basicdeliver | heartbeat] [channel <u16>] [exchange <str>] [routingkey <str>]`.

/// Advanced Message Queuing Protocol (AMQP 0-9-1 and AMQP 1.0) specification.
///
/// Syntax mapping: `amqp [version <u8>] [protocolheader | connectionstart | channelopen | basicpublish | basicdeliver | heartbeat] [channel <u16>] [exchange <str>] [routingkey <str>]`
#[doc(alias = "amqp")]
#[doc(alias = "AMQP 0-9-1")]
#[doc(alias = "AMQP 1.0")]
#[doc(alias = "ISO/IEC 19464")]
#[doc(alias = "5672")]
#[doc(alias = "version")]
#[doc(alias = "protocolheader")]
#[doc(alias = "connectionstart")]
#[doc(alias = "channelopen")]
#[doc(alias = "basicpublish")]
#[doc(alias = "basicdeliver")]
#[doc(alias = "heartbeat")]
#[doc(alias = "channel")]
#[doc(alias = "exchange")]
#[doc(alias = "routingkey")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AmqpSpec<'a> {
    /// Optional AMQP protocol version selector (`1` emits AMQP 1.0 SASL/AMQP framing).
    pub version: Option<u8>,
    /// 8-byte `AMQP\x00\x00\x09\x01` (or `AMQP\x00\x01\x00\x00` for `version 1`) header flag.
    pub is_protocol_header: bool,
    /// `Connection.Start` (Class 10, Method 10) frame flag (`connectionstart`).
    pub is_connection_start: bool,
    /// `Channel.Open` (Class 20, Method 10) frame flag (`channelopen`).
    pub is_channel_open: bool,
    /// `Basic.Publish` (Class 60, Method 40) frame flag (`basicpublish`).
    pub is_basic_publish: bool,
    /// `Basic.Deliver` (Class 60, Method 60) frame flag (`basicdeliver`).
    pub is_basic_deliver: bool,
    /// AMQP Heartbeat (Frame Type 8) flag (`heartbeat`).
    pub is_heartbeat: bool,
    /// 16-bit virtual channel number (`channel <u16>`, default `1` or `0` for connection/heartbeat).
    pub channel: Option<u16>,
    /// Target exchange name for `Basic.Publish` / `Basic.Deliver` (`exchange <str>`).
    pub exchange: Option<&'a str>,
    /// Message routing key string (`routingkey <str>`).
    pub routing_key: Option<&'a str>,
}
