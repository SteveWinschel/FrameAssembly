//! Zabbix Agent and Trapper monitoring protocol (`zabbix`) Layer 7 AST definitions.
//!
//! This module defines [`ZabbixSpec`], the zero-copy abstract syntax tree (AST) representation for
//! synthesizing Zabbix `ZBXD\x01` framed monitoring traffic across both TCP port `10050` (passive
//! Zabbix agent check `request` and `response` frames) and TCP port `10051` (active check list
//! requests via `activechecks` and trapper metric submissions via `senderdata`). Every field in
//! [`ZabbixSpec`] is optional so bare `zabbix` emits a valid passive `agent.ping` check request
//! targeting port `10050` with zero mandatory modifiers, while explicit `hostname`, `key`, and
//! `value` attributes populate Zabbix JSON payloads deterministically.
//!
//! Canonical `.frasm` syntax:
//! `a -> b zabbix [request|response|activechecks|senderdata] [key <str>] [hostname <str>] [value <str>]`

/// Zabbix Monitoring Protocol (`zabbix`) Layer 7 specification.
///
/// Syntax mapping: `zabbix [request|response|activechecks|senderdata] [key <str>] [hostname <str>] [value <str>]`
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[doc(alias = "zabbix")]
#[doc(alias = "10050")]
#[doc(alias = "10051")]
#[doc(alias = "request")]
#[doc(alias = "response")]
#[doc(alias = "activechecks")]
#[doc(alias = "senderdata")]
#[doc(alias = "key")]
#[doc(alias = "hostname")]
#[doc(alias = "value")]
pub struct ZabbixSpec<'a> {
    /// Zabbix message type (`"request"`, `"response"`, `"activechecks"`, or `"senderdata"`).
    pub msg_type: Option<&'a str>,
    /// Zabbix item key (e.g., `"agent.ping"` for passive checks or `"system.cpu.load"` for sender data).
    pub key: Option<&'a str>,
    /// Target agent or monitored host name (`hostname <str>` in `activechecks` and `senderdata` JSON payloads).
    pub hostname: Option<&'a str>,
    /// Item metric value or passive response payload (`value <str>`).
    pub value: Option<&'a str>,
}
