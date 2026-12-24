//! SNMPv1, SNMPv2c, and SNMPv3 ASN.1 BER wire payload builder implementation.
//!
//! This module implements [`build_snmp1_payload`], [`build_snmp2_payload`], and
//! [`build_snmp3_payload`] using the zero-dependency, bounded ASN.1 BER codec in [`super::ber`]
//! over UDP ports 161 (queries) and 162 (traps/informs). It translates FrameAssembly
//! [`Snmp1Spec`], [`Snmp2Spec`], and [`Snmp3Spec`] AST specifications into deterministic wire
//! bytes, supporting all 8 SNMP PDU types (`Trap`, `GetRequest`, `GetNextRequest`, `Response`,
//! `SetRequest`, `InformRequest`, `GetBulkRequest`, `Report`) and all 9 SMIv1/SMIv2 VarBind value
//! types (`nullval`, `string`, `int`, `timeticks`, `ipval`, `oidval`, `counter32`, `gauge32`,
//! `counter64`).

use super::ber::{
    Oid, ScopedPdu, ScopedPduData, SmiV1Value, SmiV2Value, Snmp3HeaderData, Snmp3Message,
    SnmpV1Message, SnmpV1Pdu, SnmpV1Pdus, SnmpV1TrapPdu, SnmpV1VarBind, SnmpV2BulkPdu,
    SnmpV2Message, SnmpV2Pdu, SnmpV2Pdus, SnmpV2VarBind, SnmpV2VarBindValue, TAG_OCTET_STRING,
    TAG_SEQUENCE, UsmSecurityParameters, encode_scoped_pdu, encode_snmp1_message,
    encode_snmp2_message, encode_snmp3_message, encode_usm_security_parameters, parse_tlv_header,
};
use super::crypto::*;
use crate::ast::*;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::net::IpAddr;
use std::collections::HashMap;

/// Compact hashable discriminant for [`SnmpAuthType`] used in [`SnmpUsmKeyCache`] keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum SnmpAuthCacheAlg {
    /// HMAC-MD5-96 (`SnmpAuthType::Md5`).
    Md5,
    /// HMAC-SHA-96 (`SnmpAuthType::Sha`).
    Sha,
    /// HMAC-SHA-256-192 (`SnmpAuthType::Sha256`).
    Sha256,
    /// HMAC-SHA-384-256 (`SnmpAuthType::Sha384`).
    Sha384,
    /// HMAC-SHA-512-384 (`SnmpAuthType::Sha512`).
    Sha512,
}

impl SnmpAuthCacheAlg {
    /// Converts a borrowed [`SnmpAuthType`] into its hashable [`SnmpAuthCacheAlg`] tag.
    const fn from_auth(auth: &SnmpAuthType) -> Self {
        match auth {
            SnmpAuthType::Md5 => Self::Md5,
            SnmpAuthType::Sha => Self::Sha,
            SnmpAuthType::Sha256 => Self::Sha256,
            SnmpAuthType::Sha384 => Self::Sha384,
            SnmpAuthType::Sha512 => Self::Sha512,
        }
    }
}

/// Per-compile SNMPv3 USM localized key (`Ku -> Kul`) cache keyed by `(auth_alg, password, engine_id)`.
pub(crate) type SnmpUsmKeyCache = HashMap<(SnmpAuthCacheAlg, String, Vec<u8>), Vec<u8>>;

/// Computes or retrieves a cached SNMPv3 USM localized key (`Kul`) for `(auth_type, password, engine_id)`.
fn derive_or_cached_usm_key(
    auth_type: &SnmpAuthType,
    pass: &str,
    engine_id_bytes: &[u8],
    key_cache: Option<&mut SnmpUsmKeyCache>,
) -> Vec<u8> {
    let alg = SnmpAuthCacheAlg::from_auth(auth_type);
    if let Some(cache) = key_cache {
        let key = (alg, pass.to_string(), engine_id_bytes.to_vec());
        if let Some(existing) = cache.get(&key) {
            return existing.clone();
        }
        let derived = derive_usm_key(auth_type, pass.as_bytes(), engine_id_bytes);
        cache.insert(key, derived.clone());
        return derived;
    }
    derive_usm_key(auth_type, pass.as_bytes(), engine_id_bytes)
}

/// Dispatches password-to-key localization for the selected SNMPv3 authentication digest.
fn derive_usm_key(auth_type: &SnmpAuthType, pass: &[u8], engine_id_bytes: &[u8]) -> Vec<u8> {
    match auth_type {
        SnmpAuthType::Md5 => password_to_key_md5(pass, engine_id_bytes),
        SnmpAuthType::Sha => password_to_key_sha1(pass, engine_id_bytes),
        SnmpAuthType::Sha256 => password_to_key_sha256(pass, engine_id_bytes),
        SnmpAuthType::Sha384 => password_to_key_sha384(pass, engine_id_bytes),
        SnmpAuthType::Sha512 => password_to_key_sha512(pass, engine_id_bytes),
    }
}

/// Locates the exact byte offset of the zeroed `auth_len`-byte `authentication_parameters`
/// slice inside a BER-encoded SNMPv3 `Message` so the computed HMAC can be patched in-place.
fn find_usm_auth_params_offset(
    whole_msg: &[u8],
    usm_bytes: &[u8],
    auth_len: usize,
) -> Option<usize> {
    // 1. Inside UsmSecurityParameters SEQUENCE, locate element #5 (`authentication_parameters` OCTET STRING).
    let (usm_tag, mut usm_pos, usm_end) = parse_tlv_header(usm_bytes, 0).ok()?;
    if usm_tag != TAG_SEQUENCE || usm_end != usm_bytes.len() {
        return None;
    }
    for _ in 0..4 {
        let (_, _, next_pos) = parse_tlv_header(usm_bytes, usm_pos).ok()?;
        usm_pos = next_pos;
    }
    let (auth_tag, auth_rel_start, auth_rel_end) = parse_tlv_header(usm_bytes, usm_pos).ok()?;
    if auth_tag != TAG_OCTET_STRING || auth_rel_end.checked_sub(auth_rel_start)? != auth_len {
        return None;
    }

    // 2. Inside top-level SNMPv3 Message SEQUENCE, locate element #3 (`msgSecurityParameters` OCTET STRING).
    let (msg_tag, mut msg_pos, msg_end) = parse_tlv_header(whole_msg, 0).ok()?;
    if msg_tag != TAG_SEQUENCE || msg_end != whole_msg.len() {
        return None;
    }
    for _ in 0..2 {
        let (_, _, next_pos) = parse_tlv_header(whole_msg, msg_pos).ok()?;
        msg_pos = next_pos;
    }
    let (sec_tag, sec_val_start, sec_val_end) = parse_tlv_header(whole_msg, msg_pos).ok()?;
    if sec_tag != TAG_OCTET_STRING || whole_msg.get(sec_val_start..sec_val_end)? != usm_bytes {
        return None;
    }

    let abs_start = sec_val_start.checked_add(auth_rel_start)?;
    let abs_end = abs_start.checked_add(auth_len)?;
    let placeholder = whole_msg.get(abs_start..abs_end)?;
    if placeholder.iter().all(|&b| b == 0) {
        Some(abs_start)
    } else {
        None
    }
}

/// Builds an SNMPv1 payload from a [`FrameStatement`].
///
/// Implements RFC 1157 PDU construction for `Trap`, `Get`, `GetNext`, `Response`, and `Set` PDUs,
/// mapping generic trap OIDs (`1.3.6.1.6.3.1.1.5.1` through `.6`) to `generic_trap` `0..=5`,
/// falling back IPv6 `agent-addr` to `0.0.0.0` per RFC 3584 §3.2 unless overridden by `agentip`,
/// and rejecting SNMPv2-only PDUs (`getbulk`, `inform`, and `report`).
pub fn build_snmp1_payload(stmt: &FrameStatement, src_ip: IpAddr) -> Result<Vec<u8>, String> {
    let spec = match &stmt.protocol_spec {
        Some(ProtocolSpec::Snmp1(s)) => Some(s),
        _ => None,
    };
    let eff_pdu_type = stmt
        .pdu_type
        .as_ref()
        .or_else(|| spec.and_then(|s| s.pdu_type.as_ref()));

    if let Some(pdu_type) = eff_pdu_type
        && matches!(
            pdu_type,
            SnmpPduType::GetBulk | SnmpPduType::Inform | SnmpPduType::Report
        )
    {
        return Err("SNMPv1 does not support GETBULK, INFORM, or REPORT".to_string());
    }

    let community_str = stmt
        .community
        .or_else(|| spec.and_then(|s| s.community))
        .unwrap_or("public");
    let community = community_str.as_bytes().to_vec();

    let pdu_type = eff_pdu_type.unwrap_or(&SnmpPduType::Trap);

    let vbs_slice: &[VarBindAst] = if !stmt.varbinds.is_empty() {
        &stmt.varbinds
    } else if let Some(s) = spec
        && !s.varbinds.is_empty()
    {
        &s.varbinds
    } else {
        &[]
    };

    let v1_varbinds = if !vbs_slice.is_empty() {
        convert_v1_varbinds(vbs_slice)?
    } else if let Some(oid_str) = stmt.oid {
        vec![SnmpV1VarBind {
            name: parse_oid(oid_str)?,
            value: SmiV1Value::Null,
        }]
    } else {
        vec![]
    };

    let pdu_data = match pdu_type {
        SnmpPduType::Trap => {
            let eff_agent_ip = stmt.agent_ip.or_else(|| spec.and_then(|s| s.agent_ip));
            let agent_ip = if let Some(IpAddr::V4(addr)) = eff_agent_ip {
                addr.octets()
            } else {
                match src_ip {
                    IpAddr::V4(addr) => addr.octets(),
                    IpAddr::V6(_) => [0, 0, 0, 0],
                }
            };

            let eff_enterprise = stmt.enterprise.or_else(|| spec.and_then(|s| s.enterprise));
            let eff_gen_trap = stmt.gen_trap.or_else(|| spec.and_then(|s| s.gen_trap));
            let eff_spec_trap = stmt.spec_trap.or_else(|| spec.and_then(|s| s.spec_trap));
            let eff_sys_up_time = stmt
                .sys_up_time
                .or_else(|| spec.and_then(|s| s.sys_up_time));

            // Fall back enterprise to stmt.oid if enterprise is not explicitly provided.
            let enterprise_str = eff_enterprise.or(stmt.oid).unwrap_or("1.3.6.1.4.1");
            let trap_oid = parse_oid(enterprise_str)?;

            // Automatically map standard RFC 1157 generic trap OIDs (1.3.6.1.6.3.1.1.5.1 through .6)
            // to generic_trap 0..=5 with specific_trap = 0 when GENTRAP is not explicitly set.
            let (generic_trap, specific_trap) = match eff_gen_trap {
                Some(g) if (0..=5).contains(&g) => (g, eff_spec_trap.unwrap_or(0)),
                Some(g) => (g, eff_spec_trap.unwrap_or(1)),
                None => {
                    let oid_to_check = stmt.oid.or(eff_enterprise);
                    match oid_to_check.map(|s| s.trim_start_matches('.')) {
                        Some("1.3.6.1.6.3.1.1.5.1") => (0, eff_spec_trap.unwrap_or(0)), // coldStart
                        Some("1.3.6.1.6.3.1.1.5.2") => (1, eff_spec_trap.unwrap_or(0)), // warmStart
                        Some("1.3.6.1.6.3.1.1.5.3") => (2, eff_spec_trap.unwrap_or(0)), // linkDown
                        Some("1.3.6.1.6.3.1.1.5.4") => (3, eff_spec_trap.unwrap_or(0)), // linkUp
                        Some("1.3.6.1.6.3.1.1.5.5") => (4, eff_spec_trap.unwrap_or(0)), // authenticationFailure
                        Some("1.3.6.1.6.3.1.1.5.6") => (5, eff_spec_trap.unwrap_or(0)), // egpNeighborLoss
                        _ => (6, eff_spec_trap.unwrap_or(1)), // enterpriseSpecific
                    }
                }
            };

            SnmpV1Pdus::Trap(SnmpV1TrapPdu {
                enterprise: trap_oid,
                agent_addr: agent_ip,
                generic_trap: i64::from(generic_trap),
                specific_trap: i64::from(specific_trap),
                time_stamp: eff_sys_up_time.unwrap_or(0),
                variable_bindings: v1_varbinds,
            })
        }
        SnmpPduType::Get => SnmpV1Pdus::GetRequest(make_v1_pdu(stmt.req_id, v1_varbinds)),
        SnmpPduType::GetNext => SnmpV1Pdus::GetNextRequest(make_v1_pdu(stmt.req_id, v1_varbinds)),
        SnmpPduType::Response => SnmpV1Pdus::GetResponse(make_v1_pdu(stmt.req_id, v1_varbinds)),
        SnmpPduType::Set => SnmpV1Pdus::SetRequest(make_v1_pdu(stmt.req_id, v1_varbinds)),
        SnmpPduType::GetBulk | SnmpPduType::Inform | SnmpPduType::Report => {
            return Err("SNMPv1 does not support GETBULK, INFORM, or REPORT".to_string());
        }
    };

    let message = SnmpV1Message {
        version: 0,
        community,
        data: pdu_data,
    };

    encode_snmp1_message(&message).map_err(|e| alloc::format!("SNMP1 encode error: {e}"))
}

/// Constructs a standard SNMPv1 request/response PDU with zeroed error fields.
fn make_v1_pdu(req_id: Option<u32>, variable_bindings: Vec<SnmpV1VarBind>) -> SnmpV1Pdu {
    SnmpV1Pdu {
        request_id: i64::from(req_id.unwrap_or(1)),
        error_status: 0,
        error_index: 0,
        variable_bindings,
    }
}

/// Builds an SNMPv2c Trap/Inform/Get payload from a [`FrameStatement`].
pub fn build_snmp2_payload(stmt: &FrameStatement) -> Result<Vec<u8>, String> {
    let spec = match &stmt.protocol_spec {
        Some(ProtocolSpec::Snmp2(s)) => Some(s),
        _ => None,
    };
    let community_str = stmt
        .community
        .or_else(|| spec.and_then(|s| s.community))
        .unwrap_or("public");

    let message = SnmpV2Message {
        version: 1,
        community: community_str.as_bytes().to_vec(),
        data: build_v2_pdus(stmt)?,
    };

    encode_snmp2_message(&message).map_err(|e| alloc::format!("SNMP2 encode error: {e}"))
}

/// Builds an SNMPv3 payload from a [`FrameStatement`].
///
/// Implements RFC 3414 (USM & DES-CBC) and RFC 3826 (AES-128-CFB) cryptography.
pub fn build_snmp3_payload(stmt: &FrameStatement) -> Result<Vec<u8>, String> {
    build_snmp3_payload_with_cache(stmt, None)
}

/// Builds an SNMPv3 payload using an optional per-compile USM localized-key cache.
pub(crate) fn build_snmp3_payload_with_cache(
    stmt: &FrameStatement,
    mut key_cache: Option<&mut SnmpUsmKeyCache>,
) -> Result<Vec<u8>, String> {
    let spec = match &stmt.protocol_spec {
        Some(ProtocolSpec::Snmp3(s)) => Some(s),
        _ => None,
    };
    let user_str = stmt
        .user
        .or_else(|| spec.and_then(|s| s.user))
        .unwrap_or("admin");
    let engine_id_str = stmt
        .engine_id
        .or_else(|| spec.and_then(|s| s.engine_id))
        .unwrap_or("8000000001");
    let engine_id_bytes = hex_to_bytes(engine_id_str)?;

    let pdu_data = build_v2_pdus(stmt)?;

    let context_name_str = stmt
        .context_name
        .or_else(|| spec.and_then(|s| s.context_name))
        .unwrap_or("");
    let scoped_pdu = ScopedPdu {
        context_engine_id: engine_id_bytes.clone(),
        context_name: context_name_str.as_bytes().to_vec(),
        data: pdu_data,
    };

    let eff_auth = stmt
        .auth
        .as_ref()
        .or_else(|| spec.and_then(|s| s.auth.as_ref()));
    let eff_priv = stmt
        .priv_param
        .as_ref()
        .or_else(|| spec.and_then(|s| s.priv_param.as_ref()));
    let eff_boots = stmt
        .engine_boots
        .or_else(|| spec.and_then(|s| s.engine_boots))
        .unwrap_or(0);
    let eff_time = stmt
        .engine_time
        .or_else(|| spec.and_then(|s| s.engine_time))
        .unwrap_or(0);
    let eff_req_id = stmt
        .req_id
        .or_else(|| spec.and_then(|s| s.req_id))
        .unwrap_or(1);

    if let Some((_, pass)) = eff_auth
        && pass.is_empty()
    {
        return Err("SNMPv3 authentication password cannot be empty".to_string());
    }
    if let Some((_, pass)) = eff_priv
        && pass.is_empty()
    {
        return Err("SNMPv3 privacy password cannot be empty".to_string());
    }
    if eff_auth.is_none() && eff_priv.is_some() {
        return Err(
            "SNMPv3 does not support privacy without authentication (noAuthPriv)".to_string(),
        );
    }

    let mut flags = 0u8;
    if eff_auth.is_some() {
        flags |= 1; // authFlag
    }
    if eff_priv.is_some() {
        flags |= 2; // privFlag
    }
    let pdu_type = stmt
        .pdu_type
        .as_ref()
        .or_else(|| spec.and_then(|s| s.pdu_type.as_ref()))
        .unwrap_or(&SnmpPduType::Trap);
    let is_confirmed = matches!(
        pdu_type,
        SnmpPduType::Get
            | SnmpPduType::GetNext
            | SnmpPduType::GetBulk
            | SnmpPduType::Set
            | SnmpPduType::Inform
    );
    if is_confirmed {
        flags |= 4; // reportableFlag (RFC 3412 §6.2)
    }

    let auth_len = match eff_auth.map(|(t, _)| t) {
        Some(SnmpAuthType::Md5) | Some(SnmpAuthType::Sha) => 12,
        Some(SnmpAuthType::Sha256) => 24,
        Some(SnmpAuthType::Sha384) => 32,
        Some(SnmpAuthType::Sha512) => 48,
        None => 0,
    };

    // Deterministic 8-byte salt for reproducible PCAP generation (RFC 3414 / RFC 3826)
    let deterministic_salt: [u8; 8] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];

    let mut usm_params = UsmSecurityParameters {
        authoritative_engine_id: engine_id_bytes.clone(),
        authoritative_engine_boots: i64::from(eff_boots),
        authoritative_engine_time: i64::from(eff_time),
        user_name: user_str.as_bytes().to_vec(),
        authentication_parameters: vec![0; auth_len],
        privacy_parameters: if eff_priv.is_some() {
            deterministic_salt.to_vec()
        } else {
            vec![]
        },
    };

    let auth_key = eff_auth.map(|(auth_type, pass)| {
        derive_or_cached_usm_key(auth_type, pass, &engine_id_bytes, key_cache.as_deref_mut())
    });

    let priv_key = eff_priv.map(|(_priv_type, pass)| {
        let hasher = eff_auth.map(|(t, _)| t).unwrap_or(&SnmpAuthType::Md5);
        derive_or_cached_usm_key(hasher, pass, &engine_id_bytes, key_cache)
    });

    let usm_bytes = encode_usm_security_parameters(&usm_params)
        .map_err(|e| alloc::format!("USM encode error: {e}"))?;

    let scoped_data = if let Some((priv_type, _)) = eff_priv {
        let plaintext_scoped = encode_scoped_pdu(&scoped_pdu)
            .map_err(|e| alloc::format!("ScopedPdu encode error: {e}"))?;
        let pk = priv_key
            .as_ref()
            .ok_or_else(|| "Privacy key missing".to_string())?;
        let ciphertext = match priv_type {
            SnmpPrivType::Des => {
                let des_key = pk.get(0..8).ok_or_else(|| {
                    "Privacy key too short for DES (need at least 16 bytes)".to_string()
                })?;
                let pre_iv = pk.get(8..16).ok_or_else(|| {
                    "Privacy key too short for DES (need at least 16 bytes)".to_string()
                })?;
                let mut iv = [0u8; 8];
                for (dst, (&p, &s)) in iv
                    .iter_mut()
                    .zip(pre_iv.iter().zip(deterministic_salt.iter()))
                {
                    *dst = p ^ s;
                }
                encrypt_des(des_key, &iv, &plaintext_scoped)?
            }
            SnmpPrivType::Aes => {
                let aes_key = pk.get(0..16).ok_or_else(|| {
                    "Privacy key too short for AES (need at least 16 bytes)".to_string()
                })?;
                let mut iv = [0u8; 16];
                iv[0..4].copy_from_slice(&eff_boots.to_be_bytes());
                iv[4..8].copy_from_slice(&eff_time.to_be_bytes());
                iv[8..16].copy_from_slice(&deterministic_salt);
                encrypt_aes128(aes_key, &iv, &plaintext_scoped)?
            }
        };
        ScopedPduData::Encrypted(ciphertext)
    } else {
        ScopedPduData::Cleartext(scoped_pdu)
    };

    let mut message = Snmp3Message {
        version: 3,
        global_data: Snmp3HeaderData {
            message_id: i64::from(eff_req_id),
            max_size: 65507,
            flags,
            security_model: 3,
        },
        security_parameters: usm_bytes.clone(),
        scoped_data,
    };

    if let Some((auth_type, _)) = eff_auth {
        let mut whole_msg =
            encode_snmp3_message(&message).map_err(|e| alloc::format!("Msg encode error: {e}"))?;
        let ak = auth_key
            .as_ref()
            .ok_or_else(|| "Auth key missing".to_string())?;
        let mac = match auth_type {
            SnmpAuthType::Md5 => sign_md5(ak, &whole_msg)?,
            SnmpAuthType::Sha => sign_sha1(ak, &whole_msg)?,
            SnmpAuthType::Sha256 => sign_sha256(ak, &whole_msg)?,
            SnmpAuthType::Sha384 => sign_sha384(ak, &whole_msg)?,
            SnmpAuthType::Sha512 => sign_sha512(ak, &whole_msg)?,
        };
        if mac.len() == auth_len
            && let Some(auth_off) = find_usm_auth_params_offset(&whole_msg, &usm_bytes, auth_len)
            && let Some(auth_end) = auth_off.checked_add(auth_len)
            && let Some(slot) = whole_msg.get_mut(auth_off..auth_end)
        {
            slot.copy_from_slice(&mac);
            return Ok(whole_msg);
        }
        usm_params.authentication_parameters = mac;
        message.security_parameters = encode_usm_security_parameters(&usm_params)
            .map_err(|e| alloc::format!("USM encode error: {e}"))?;
    }

    encode_snmp3_message(&message).map_err(|e| alloc::format!("SNMP3 encode error: {e}"))
}

/// Decodes a non-empty, even-length ASCII hexadecimal string (with optional `0x` / `0X` prefix) into bytes.
fn hex_to_bytes(hex: &str) -> Result<Vec<u8>, String> {
    let hex = hex
        .strip_prefix("0x")
        .or_else(|| hex.strip_prefix("0X"))
        .unwrap_or(hex);
    if hex.is_empty() {
        return Err("SNMPv3 engineid cannot be empty".to_string());
    }
    if !hex.is_ascii() || !hex.len().is_multiple_of(2) {
        return Err(alloc::format!(
            "Invalid SNMPv3 engineid '{hex}': expected an even number of hexadecimal digits"
        ));
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().as_chunks::<2>().0 {
        let pair_str = core::str::from_utf8(pair).map_err(|_| "Invalid hex")?;
        let b = u8::from_str_radix(pair_str, 16).map_err(|_| {
            alloc::format!("Invalid SNMPv3 engineid '{hex}': contains non-hexadecimal characters")
        })?;
        bytes.push(b);
    }
    Ok(bytes)
}

/// Parses an OID dot-notation string into a validated [`Oid`].
fn parse_oid(oid_str: &str) -> Result<Oid, String> {
    let mut oid_vec = Vec::new();
    for s in oid_str.trim_start_matches('.').split('.') {
        match s.parse::<u32>() {
            Ok(val) => oid_vec.push(val),
            Err(_) => return Err(alloc::format!("Invalid OID segment: '{s}'")),
        }
    }
    if oid_vec.len() < 2 {
        return Err(alloc::format!(
            "Invalid OID '{oid_str}': must contain at least 2 arcs"
        ));
    }
    if oid_vec[0] > 2 || (oid_vec[0] < 2 && oid_vec[1] >= 40) {
        return Err(alloc::format!(
            "Invalid OID '{oid_str}': invalid root/second arc combination"
        ));
    }
    Oid::new(oid_vec).map_err(|_| "Invalid OID structure".to_string())
}

/// Converts AST [`VarBindAst`] nodes into BER SNMPv2/v3 variable bindings.
fn convert_varbinds(vbs: &[VarBindAst]) -> Result<Vec<SnmpV2VarBind>, String> {
    let mut out = Vec::with_capacity(vbs.len());
    for vb in vbs {
        let name = parse_oid(vb.oid)?;
        let value = match &vb.val {
            VarBindType::Null => SnmpV2VarBindValue::Unspecified,
            VarBindType::String(s) => {
                SnmpV2VarBindValue::Value(SmiV2Value::OctetString(s.as_bytes().to_vec()))
            }
            VarBindType::Int(i) => SnmpV2VarBindValue::Value(SmiV2Value::Integer(i64::from(*i))),
            VarBindType::TimeTicks(t) => SnmpV2VarBindValue::Value(SmiV2Value::TimeTicks(*t)),
            VarBindType::Ip(ip) => match ip {
                IpAddr::V4(v4) => SnmpV2VarBindValue::Value(SmiV2Value::IpAddress(v4.octets())),
                IpAddr::V6(v6) => {
                    SnmpV2VarBindValue::Value(SmiV2Value::OctetString(v6.octets().to_vec()))
                }
            },
            VarBindType::OidVal(oid_str) => {
                SnmpV2VarBindValue::Value(SmiV2Value::ObjectId(parse_oid(oid_str)?))
            }
            VarBindType::Counter32(c) => SnmpV2VarBindValue::Value(SmiV2Value::Counter32(*c)),
            VarBindType::Gauge32(g) => SnmpV2VarBindValue::Value(SmiV2Value::Gauge32(*g)),
            VarBindType::Counter64(c) => SnmpV2VarBindValue::Value(SmiV2Value::Counter64(*c)),
        };
        out.push(SnmpV2VarBind { name, value });
    }
    Ok(out)
}

/// Converts AST [`VarBindAst`] nodes into BER SNMPv1 variable bindings.
fn convert_v1_varbinds(vbs: &[VarBindAst]) -> Result<Vec<SnmpV1VarBind>, String> {
    let mut out = Vec::with_capacity(vbs.len());
    for vb in vbs {
        let name = parse_oid(vb.oid)?;
        let value = match &vb.val {
            VarBindType::Null => SmiV1Value::Null,
            VarBindType::String(s) => SmiV1Value::OctetString(s.as_bytes().to_vec()),
            VarBindType::Int(i) => SmiV1Value::Integer(i64::from(*i)),
            VarBindType::TimeTicks(t) => SmiV1Value::TimeTicks(*t),
            VarBindType::Ip(ip) => match ip {
                IpAddr::V4(v4) => SmiV1Value::IpAddress(v4.octets()),
                IpAddr::V6(v6) => SmiV1Value::OctetString(v6.octets().to_vec()),
            },
            VarBindType::OidVal(oid_str) => SmiV1Value::ObjectId(parse_oid(oid_str)?),
            VarBindType::Counter32(c) => SmiV1Value::Counter32(*c),
            VarBindType::Gauge32(g) => SmiV1Value::Gauge32(*g),
            VarBindType::Counter64(_) => {
                return Err(
                    "Counter64 is not supported in SNMPv1 (introduced in SNMPv2 SMIv2 RFC 2578)"
                        .to_string(),
                );
            }
        };
        out.push(SnmpV1VarBind { name, value });
    }
    Ok(out)
}

/// Builds SNMPv2/v3 PDUs respecting RFC 3416 `VarBind` ordering.
///
/// For `Trap` and `Inform` PDUs, `sysUpTime.0` and `snmpTrapOID.0` are always prepended
/// as the first two `VarBind` entries, followed by user `VarBind` entries.
/// For request PDUs, only requested `VarBind` entries are encoded.
fn build_v2_pdus(stmt: &FrameStatement) -> Result<SnmpV2Pdus, String> {
    let (s2, s3) = match &stmt.protocol_spec {
        Some(ProtocolSpec::Snmp2(s)) => (Some(s), None),
        Some(ProtocolSpec::Snmp3(s)) => (None, Some(s)),
        _ => (None, None),
    };
    let pdu_type = stmt
        .pdu_type
        .as_ref()
        .or_else(|| s2.and_then(|s| s.pdu_type.as_ref()))
        .or_else(|| s3.and_then(|s| s.pdu_type.as_ref()))
        .unwrap_or(&SnmpPduType::Trap);
    let is_notification = matches!(pdu_type, SnmpPduType::Trap | SnmpPduType::Inform);

    let vbs_slice: &[VarBindAst] = if !stmt.varbinds.is_empty() {
        &stmt.varbinds
    } else if let Some(s) = s2
        && !s.varbinds.is_empty()
    {
        &s.varbinds
    } else if let Some(s) = s3
        && !s.varbinds.is_empty()
    {
        &s.varbinds
    } else {
        &[]
    };

    let varbinds = if is_notification {
        let sys_up_time_oid = Oid::new(vec![1, 3, 6, 1, 2, 1, 1, 3, 0])
            .map_err(|_| "Invalid sysUpTime OID".to_string())?;
        let snmp_trap_oid_name = Oid::new(vec![1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0])
            .map_err(|_| "Invalid snmpTrapOID".to_string())?;
        let requested_trap_oid = parse_oid(stmt.oid.unwrap_or("1.3.6.1.6.3.1.1.5.3"))?;

        let mut vbs = vec![
            SnmpV2VarBind {
                name: sys_up_time_oid,
                value: SnmpV2VarBindValue::Value(SmiV2Value::TimeTicks(
                    stmt.sys_up_time.unwrap_or(0),
                )),
            },
            SnmpV2VarBind {
                name: snmp_trap_oid_name,
                value: SnmpV2VarBindValue::Value(SmiV2Value::ObjectId(requested_trap_oid)),
            },
        ];
        vbs.extend(convert_varbinds(vbs_slice)?);
        vbs
    } else if !vbs_slice.is_empty() {
        convert_varbinds(vbs_slice)?
    } else if matches!(pdu_type, SnmpPduType::Report) {
        // RFC 3414 §2.2 / §3.2: Report PDUs convey an authoritative USM counter VarBind
        // (`usmStatsUnknownEngineIDs.0` = `1.3.6.1.6.3.15.1.1.4.0` when no OID is specified).
        let report_oid = parse_oid(stmt.oid.unwrap_or("1.3.6.1.6.3.15.1.1.4.0"))?;
        vec![SnmpV2VarBind {
            name: report_oid,
            value: SnmpV2VarBindValue::Value(SmiV2Value::Counter32(1)),
        }]
    } else if let Some(oid_str) = stmt.oid {
        vec![SnmpV2VarBind {
            name: parse_oid(oid_str)?,
            value: SnmpV2VarBindValue::Unspecified,
        }]
    } else {
        vec![]
    };

    let req_id = stmt
        .req_id
        .or_else(|| s2.and_then(|s| s.req_id))
        .or_else(|| s3.and_then(|s| s.req_id))
        .unwrap_or(1)
        .cast_signed();
    let non_repeaters = stmt
        .non_repeaters
        .or_else(|| s2.and_then(|s| s.non_repeaters))
        .or_else(|| s3.and_then(|s| s.non_repeaters))
        .unwrap_or(0);
    let max_repetitions = stmt
        .max_repetitions
        .or_else(|| s2.and_then(|s| s.max_repetitions))
        .or_else(|| s3.and_then(|s| s.max_repetitions))
        .unwrap_or(10);

    if matches!(pdu_type, SnmpPduType::GetBulk) {
        return Ok(SnmpV2Pdus::GetBulkRequest(SnmpV2BulkPdu {
            request_id: req_id,
            non_repeaters,
            max_repetitions,
            variable_bindings: varbinds,
        }));
    }

    let pdu = SnmpV2Pdu {
        request_id: req_id,
        error_status: 0,
        error_index: 0,
        variable_bindings: varbinds,
    };

    match pdu_type {
        SnmpPduType::Trap => Ok(SnmpV2Pdus::Trap(pdu)),
        SnmpPduType::Get => Ok(SnmpV2Pdus::GetRequest(pdu)),
        SnmpPduType::Set => Ok(SnmpV2Pdus::SetRequest(pdu)),
        SnmpPduType::Response => Ok(SnmpV2Pdus::Response(pdu)),
        SnmpPduType::Inform => Ok(SnmpV2Pdus::InformRequest(pdu)),
        SnmpPduType::GetNext => Ok(SnmpV2Pdus::GetNextRequest(pdu)),
        SnmpPduType::Report => Ok(SnmpV2Pdus::Report(pdu)),
        SnmpPduType::GetBulk => Err("Unexpected GETBULK PDU".to_string()),
    }
}
