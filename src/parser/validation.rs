//! Semantic validation pass for parsed FrameAssembly AST programs.
//!
//! This module implements [`validate_semantics`], the second stage of the FrameAssembly front-end
//! compiler pipeline. After lexical analysis and syntactic parsing produce a [`Program`], this
//! pass verifies structural and domain invariants across `host`, `flow`, and `compile` blocks,
//! including duplicate symbol detection, strict numeric field bounds (`0..=255` `<u8>`, `0..=65535`
//! `<u16>`, `vlan`/`qinq`/`innervlan` `0..=4095`, `pcp` `0..=7`, `dscp` `0..=63`, `ttl` `0..=255`),
//! RFC 1035 DNS label bounds, SNMPv3 `engineid` hex validation, cross-protocol modifier rules,
//! flow parameter arity, and homogeneous IPv4/IPv6 or pure-L2 endpoint addressing.

use alloc::string::{String, ToString};
use core::net::IpAddr;
use std::collections::{HashMap, HashSet};

use crate::ast::*;
use crate::error::{CompilerError, CompilerWarning};

/// Frame and wire-byte resource ceilings enforced during semantic validation and compilation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompileLimits {
    /// Maximum statically emitted frame count (`None` for unlimited native CLI streaming).
    pub max_frames: Option<u64>,
    /// Maximum serialized wire byte count (`None` for unlimited native CLI streaming).
    pub max_bytes: Option<usize>,
}

impl CompileLimits {
    /// Unlimited native CLI compilation limits (arithmetic `u64` overflow still errors).
    pub const UNLIMITED: Self = Self {
        max_frames: None,
        max_bytes: None,
    };

    /// Safety limits enforced for WebAssembly / browser compilation (`100,000` frames / `256 MiB`).
    pub const WASM: Self = Self {
        max_frames: Some(100_000),
        max_bytes: Some(256 * 1024 * 1024),
    };
}

/// Returns the static IP version of a host (`Some(true)` = IPv4, `Some(false)` = IPv6, `None` = MAC-only).
#[inline]
fn host_ip_family(host: &HostDef<'_>) -> Option<bool> {
    if let Some(ip) = host.ip {
        return Some(ip.is_ipv4());
    }
    match host.ip_spec {
        Some(HostIpSpec::Literal(ip)) => Some(ip.is_ipv4()),
        Some(HostIpSpec::RandomV4) => Some(true),
        Some(HostIpSpec::RandomV6) => Some(false),
        None => None,
    }
}

/// Returns `true` when `stmt` emits a TCP or SCTP frame (directly or as L7 default transport).
fn frame_uses_tcp_or_sctp(stmt: &FrameStatement<'_>) -> bool {
    if matches!(stmt.protocol, Protocol::Tcp | Protocol::Sctp) {
        return true;
    }
    if matches!(
        stmt.l4.transport,
        Some(TransportProto::Tcp | TransportProto::Sctp)
    ) {
        return true;
    }
    if stmt.l4.transport.is_none() {
        let meta = stmt.protocol.meta();
        return meta.default_tcp || meta.is_native_sctp();
    }
    false
}

/// Returns `true` when a [`FlowStatement`] slice emits TCP/SCTP directly or transitively via flows.
fn flow_items_use_tcp_or_sctp(
    items: &[FlowStatement<'_>],
    flow_map: &HashMap<String, &FlowDef<'_>>,
    visiting: &mut HashSet<String>,
    memo: &mut HashMap<String, bool>,
) -> bool {
    for item in items {
        match item {
            FlowStatement::Frame(stmt) => {
                if frame_uses_tcp_or_sctp(stmt) {
                    return true;
                }
            }
            FlowStatement::Invocation(inv) => {
                let key = inv.name.to_ascii_lowercase();
                if let Some(&cached) = memo.get(&key) {
                    if cached {
                        return true;
                    }
                    continue;
                }
                if !visiting.insert(key.clone()) {
                    continue;
                }
                let result = flow_map.get(&key).is_some_and(|flow| {
                    if flow.body.is_empty() && !flow.statements.is_empty() {
                        flow.statements.iter().any(frame_uses_tcp_or_sctp)
                    } else {
                        flow_items_use_tcp_or_sctp(&flow.body, flow_map, visiting, memo)
                    }
                });
                visiting.remove(&key);
                memo.insert(key, result);
                if result {
                    return true;
                }
            }
            FlowStatement::Repeat { body, .. } | FlowStatement::Iterate { body, .. } => {
                if flow_items_use_tcp_or_sctp(body, flow_map, visiting, memo) {
                    return true;
                }
            }
            FlowStatement::Sweep { body, .. } => {
                if flow_items_use_tcp_or_sctp(
                    core::slice::from_ref(body.as_ref()),
                    flow_map,
                    visiting,
                    memo,
                ) {
                    return true;
                }
            }
        }
    }
    false
}

/// Returns `true` when a [`RunStatement`] slice emits TCP/SCTP directly or transitively via flows.
fn run_items_use_tcp_or_sctp(
    items: &[RunStatement<'_>],
    flow_map: &HashMap<String, &FlowDef<'_>>,
    visiting: &mut HashSet<String>,
    memo: &mut HashMap<String, bool>,
) -> bool {
    for item in items {
        match item {
            RunStatement::Frame(stmt) => {
                if frame_uses_tcp_or_sctp(stmt) {
                    return true;
                }
            }
            RunStatement::Invocation(inv) => {
                let key = inv.name.to_ascii_lowercase();
                let result = if let Some(&cached) = memo.get(&key) {
                    cached
                } else if !visiting.insert(key.clone()) {
                    false
                } else {
                    let res = flow_map.get(&key).is_some_and(|flow| {
                        if flow.body.is_empty() && !flow.statements.is_empty() {
                            flow.statements.iter().any(frame_uses_tcp_or_sctp)
                        } else {
                            flow_items_use_tcp_or_sctp(&flow.body, flow_map, visiting, memo)
                        }
                    });
                    visiting.remove(&key);
                    memo.insert(key, res);
                    res
                };
                if result {
                    return true;
                }
            }
            RunStatement::Repeat { body, .. } | RunStatement::Iterate { body, .. } => {
                if run_items_use_tcp_or_sctp(body, flow_map, visiting, memo) {
                    return true;
                }
            }
            RunStatement::Sweep { body, .. } => {
                if run_items_use_tcp_or_sctp(
                    core::slice::from_ref(body.as_ref()),
                    flow_map,
                    visiting,
                    memo,
                ) {
                    return true;
                }
            }
        }
    }
    false
}

/// Emits a non-fatal warning pointing at the `repeat` keyword (`6` bytes when present).
fn push_repeat_tcp_warning(warnings: &mut Vec<CompilerWarning>, src: &str, span: (usize, usize)) {
    let kw_len = if src.get(span.0..span.0.saturating_add(6)) == Some("repeat") {
        6
    } else {
        span.1
    };
    warnings.push(CompilerWarning {
        file: None,
        message: "repeat now makes exact copies; use iterate to re-run lines".to_string(),
        span: (span.0, kw_len),
        help: Some("replace 'repeat' with 'iterate'".to_string()),
    });
}

/// Collects warnings for `repeat N { ... }` (`N > 1`) blocks wrapping TCP/SCTP in `flow` bodies.
fn collect_flow_repeat_warnings(
    items: &[FlowStatement<'_>],
    flow_map: &HashMap<String, &FlowDef<'_>>,
    memo: &mut HashMap<String, bool>,
    src: &str,
    warnings: &mut Vec<CompilerWarning>,
) {
    for item in items {
        match item {
            FlowStatement::Repeat { count, body, span } => {
                if *count > 1 {
                    let mut visiting = HashSet::new();
                    if flow_items_use_tcp_or_sctp(body, flow_map, &mut visiting, memo) {
                        push_repeat_tcp_warning(warnings, src, *span);
                    }
                }
                collect_flow_repeat_warnings(body, flow_map, memo, src, warnings);
            }
            FlowStatement::Iterate { body, .. } => {
                collect_flow_repeat_warnings(body, flow_map, memo, src, warnings);
            }
            FlowStatement::Sweep { body, .. } => {
                collect_flow_repeat_warnings(
                    core::slice::from_ref(body.as_ref()),
                    flow_map,
                    memo,
                    src,
                    warnings,
                );
            }
            FlowStatement::Frame(_) | FlowStatement::Invocation(_) => {}
        }
    }
}

/// Collects warnings for `repeat N { ... }` (`N > 1`) blocks wrapping TCP/SCTP in `compile`.
fn collect_run_repeat_warnings(
    items: &[RunStatement<'_>],
    flow_map: &HashMap<String, &FlowDef<'_>>,
    memo: &mut HashMap<String, bool>,
    src: &str,
    warnings: &mut Vec<CompilerWarning>,
) {
    for item in items {
        match item {
            RunStatement::Repeat { count, body, span } => {
                if *count > 1 {
                    let mut visiting = HashSet::new();
                    if run_items_use_tcp_or_sctp(body, flow_map, &mut visiting, memo) {
                        push_repeat_tcp_warning(warnings, src, *span);
                    }
                }
                collect_run_repeat_warnings(body, flow_map, memo, src, warnings);
            }
            RunStatement::Iterate { body, .. } => {
                collect_run_repeat_warnings(body, flow_map, memo, src, warnings);
            }
            RunStatement::Sweep { body, .. } => {
                collect_run_repeat_warnings(
                    core::slice::from_ref(body.as_ref()),
                    flow_map,
                    memo,
                    src,
                    warnings,
                );
            }
            RunStatement::Frame(_) | RunStatement::Invocation(_) => {}
        }
    }
}

/// Computes the inclusive step count for a literal range `(start, end)` (`None` if non-literal
/// or overflows `u64`).
fn literal_range_len(
    start: &Argument<'_>,
    end: &Argument<'_>,
) -> Result<Option<u64>, &'static str> {
    match (start, end) {
        (Argument::Int(a), Argument::Int(b)) => {
            let diff = a.abs_diff(*b);
            let count = diff
                .checked_add(1)
                .ok_or("Sweep range exceeds u64 frame count limit")?;
            u64::try_from(count)
                .map(Some)
                .map_err(|_| "Sweep range exceeds u64 frame count limit")
        }
        (Argument::Ip(IpAddr::V4(a)), Argument::Ip(IpAddr::V4(b))) => {
            let diff = u64::from(u32::from(*a).abs_diff(u32::from(*b)));
            diff.checked_add(1)
                .map(Some)
                .ok_or("Sweep IPv4 range exceeds u64 frame count limit")
        }
        (Argument::Ip(IpAddr::V6(a)), Argument::Ip(IpAddr::V6(b))) => {
            let diff = u128::from(*a).abs_diff(u128::from(*b));
            let count = diff
                .checked_add(1)
                .ok_or("Sweep IPv6 range exceeds u64 frame count limit")?;
            u64::try_from(count)
                .map(Some)
                .map_err(|_| "Sweep IPv6 range exceeds u64 frame count limit")
        }
        (Argument::Variable(_), _) | (_, Argument::Variable(_)) => Ok(None),
        _ => Err("Invalid range bounds: expected matching integer or IP family endpoints"),
    }
}

/// Validates `host { mac <other_host> }` alias existence (unless deferred) and rejects cycles.
fn validate_mac_aliases(
    hosts: &[HostDef<'_>],
    host_map: &HashMap<String, &HostDef<'_>>,
    allow_external_alias: bool,
    src: &str,
) -> Result<(), CompilerError> {
    let mut state: HashMap<String, u8> = HashMap::new();
    for host in hosts {
        let start_key = host.name.to_ascii_lowercase();
        if state.get(&start_key).copied().unwrap_or(0) != 0 {
            continue;
        }
        let mut cur = host;
        let mut chain: Vec<String> = Vec::new();
        loop {
            let cur_key = cur.name.to_ascii_lowercase();
            match state.get(&cur_key).copied().unwrap_or(0) {
                2 => break,
                1 => {
                    let span = match cur.mac_spec {
                        Some(HostMacSpec::Alias(_, sp)) => sp,
                        _ => cur.span,
                    };
                    return sem_err(
                        src,
                        span,
                        alloc::format!("Cyclic host MAC alias detected involving '{}'", cur.name),
                    );
                }
                _ => {}
            }
            state.insert(cur_key.clone(), 1);
            chain.push(cur_key);
            let Some(HostMacSpec::Alias(target, target_span)) = cur.mac_spec else {
                break;
            };
            let target_key = target.to_ascii_lowercase();
            let Some(next_host) = host_map.get(&target_key).copied() else {
                if allow_external_alias {
                    break;
                }
                return sem_err(
                    src,
                    target_span,
                    alloc::format!(
                        "Undefined host '{target}' referenced by 'mac {target}' in host '{}'",
                        cur.name
                    ),
                );
            };
            cur = next_host;
        }
        for key in chain {
            state.insert(key, 2);
        }
    }
    Ok(())
}

/// Validates a single `FrameStatement`'s dynamic bindings (range bounds, count, and sweep scoping).
fn validate_frame_bindings(
    stmt: &FrameStatement<'_>,
    in_sweep: bool,
    implicit_sweep: bool,
    src: &str,
) -> Result<(), CompilerError> {
    let mut range_count = 0usize;
    let mut seen_slots: HashSet<&'static str> = HashSet::new();
    for binding in &stmt.bindings {
        if !matches!(binding.slot, "wait" | "payload") && !seen_slots.insert(binding.slot) {
            return sem_err(
                src,
                binding.span,
                alloc::format!("Duplicate statement modifier '{}'", binding.slot),
            );
        }
        if let FieldBindingValue::Range { start, end } = &binding.value {
            if matches!(
                binding.slot,
                "oid"
                    | "srcmac"
                    | "dstmac"
                    | "sha"
                    | "tha"
                    | "wait"
                    | "payload"
                    | "hexpayload"
                    | "comment"
                    | "qname"
                    | "qtype"
                    | "sni"
                    | "uri"
                    | "hosthdr"
                    | "method"
                    | "reason"
                    | "user"
                    | "community"
                    | "body"
                    | "netmask"
                    | "subnetmask"
            ) {
                return sem_err(
                    src,
                    binding.span,
                    alloc::format!(
                        "Ranges only support integer, port, VLAN, or IP fields (not '{}')",
                        binding.slot
                    ),
                );
            }
            if !in_sweep && !implicit_sweep {
                return sem_err(
                    src,
                    binding.span,
                    "Range 'a..b' requires a 'sweep { ... }' block or 'implicitsweep' in config { ... }",
                );
            }
            range_count += 1;
            if range_count > 1 {
                return sem_err(
                    src,
                    binding.span,
                    "A single 'sweep { ... }' statement permits at most one 'a..b' range",
                );
            }
            if let Err(msg) = literal_range_len(start, end) {
                return sem_err(src, binding.span, msg);
            }
        }
    }
    Ok(())
}

/// Validates a `TemplateInvocation`'s range count and sweep scoping.
fn validate_invocation_ranges(
    inv: &TemplateInvocation<'_>,
    in_sweep: bool,
    implicit_sweep: bool,
    src: &str,
) -> Result<(), CompilerError> {
    let mut range_count = 0usize;
    for arg in &inv.args {
        if let Argument::Range { start, end, span } = arg {
            if !in_sweep && !implicit_sweep {
                return sem_err(
                    src,
                    *span,
                    "Range 'a..b' requires a 'sweep { ... }' block or 'implicitsweep' in config { ... }",
                );
            }
            range_count += 1;
            if range_count > 1 {
                return sem_err(
                    src,
                    *span,
                    "A single 'sweep { ... }' statement permits at most one 'a..b' range",
                );
            }
            if let Err(msg) = literal_range_len(start, end) {
                return sem_err(src, *span, msg);
            }
        }
    }
    Ok(())
}

/// Checks whether a single bound argument matches the declared [`ParamType`] of a flow parameter.
#[allow(
    clippy::too_many_arguments,
    reason = "threaded type-checking context avoids per-call wrapper allocation"
)]
fn validate_arg_type(
    arg: &Argument<'_>,
    expected: ParamType,
    flow_name: &str,
    param_name: &str,
    caller_env: &HashMap<String, &HostDef<'_>>,
    caller_param_types: &HashMap<String, Option<ParamType>>,
    host_map: &HashMap<String, &HostDef<'_>>,
    span: (usize, usize),
    src: &str,
) -> Result<(), CompilerError> {
    let mismatch = |got: &str| {
        sem_err(
            src,
            span,
            alloc::format!(
                "Type mismatch for parameter '{}' in flow '{}': expected {}, got {got}",
                param_name,
                flow_name,
                expected.as_str()
            ),
        )
    };
    match arg {
        Argument::Random => match expected {
            ParamType::Host | ParamType::Netmask | ParamType::Cidr => mismatch("random"),
            _ => Ok(()),
        },
        Argument::Range { start, end, .. } => {
            if !matches!(expected, ParamType::Port | ParamType::Vlan | ParamType::Int) {
                return mismatch("range");
            }
            validate_arg_type(
                start,
                expected,
                flow_name,
                param_name,
                caller_env,
                caller_param_types,
                host_map,
                span,
                src,
            )?;
            validate_arg_type(
                end,
                expected,
                flow_name,
                param_name,
                caller_env,
                caller_param_types,
                host_map,
                span,
                src,
            )
        }
        Argument::Int(val) => match expected {
            ParamType::Int => Ok(()),
            ParamType::Port => {
                if (0..=65535).contains(val) {
                    Ok(())
                } else {
                    sem_err(
                        src,
                        span,
                        alloc::format!("port {val} out of range (0..=65535)"),
                    )
                }
            }
            ParamType::Vlan => {
                if (0..=4095).contains(val) {
                    Ok(())
                } else {
                    sem_err(
                        src,
                        span,
                        alloc::format!("VLAN ID {val} out of range (0..=4095)"),
                    )
                }
            }
            _ => mismatch("int"),
        },
        Argument::Ip(ip) => match expected {
            ParamType::Ip => Ok(()),
            ParamType::Ipv4 if ip.is_ipv4() => Ok(()),
            ParamType::Ipv4 => mismatch("ipv6"),
            ParamType::Ipv6 if ip.is_ipv6() => Ok(()),
            ParamType::Ipv6 => mismatch("ipv4"),
            ParamType::Netmask => {
                if super::config::is_valid_ipv4_netmask(*ip) {
                    Ok(())
                } else {
                    sem_err(
                        src,
                        span,
                        alloc::format!(
                            "Invalid netmask '{ip}': expected a contiguous IPv4 subnet mask (for example: 255.255.255.0)"
                        ),
                    )
                }
            }
            _ => mismatch("ip"),
        },
        Argument::Cidr(_) => match expected {
            ParamType::Cidr => Ok(()),
            _ => mismatch("cidr"),
        },
        Argument::Mac(_) => match expected {
            ParamType::Mac => Ok(()),
            _ => mismatch("mac"),
        },
        Argument::DurationNs(_) => match expected {
            ParamType::Time => Ok(()),
            _ => mismatch("time"),
        },
        Argument::Text(_) => match expected {
            ParamType::Text => Ok(()),
            _ => mismatch("text"),
        },
        Argument::Hex(_) => match expected {
            ParamType::Hex => Ok(()),
            _ => mismatch("hex"),
        },
        Argument::Oid(_) => match expected {
            ParamType::Oid => Ok(()),
            _ => mismatch("oid"),
        },
        Argument::Variable(name) => {
            let key = name.to_ascii_lowercase();
            if let Some(host) = caller_env.get(&key).or_else(|| host_map.get(&key)) {
                return match expected {
                    ParamType::Host | ParamType::Ip => Ok(()),
                    ParamType::Ipv4 => match host_ip_family(host) {
                        Some(true) => Ok(()),
                        Some(false) => mismatch("ipv6 host"),
                        None => mismatch("MAC-only host"),
                    },
                    ParamType::Ipv6 => match host_ip_family(host) {
                        Some(false) => Ok(()),
                        Some(true) => mismatch("ipv4 host"),
                        None => mismatch("MAC-only host"),
                    },
                    _ => mismatch("host"),
                };
            }
            if let Some(Some(src_ty)) = caller_param_types.get(&key) {
                let compatible = *src_ty == expected
                    || (expected == ParamType::Ip
                        && matches!(src_ty, ParamType::Ipv4 | ParamType::Ipv6 | ParamType::Host))
                    || (expected == ParamType::Int
                        && matches!(src_ty, ParamType::Port | ParamType::Vlan));
                if compatible {
                    return Ok(());
                }
                return mismatch(src_ty.as_str());
            }
            Ok(())
        }
    }
}

/// Validates static IP-family homogeneity on the 8 IP-family-specific standard-library flows.
fn validate_stdlib_flow_families(
    inv: &TemplateInvocation<'_>,
    caller_env: &HashMap<String, &HostDef<'_>>,
    host_map: &HashMap<String, &HostDef<'_>>,
    src: &str,
) -> Result<(), CompilerError> {
    let lower = inv.name.to_ascii_lowercase();
    let resolve_host = |arg: &Argument<'_>| -> Option<&HostDef<'_>> {
        let Argument::Variable(name) = arg else {
            return None;
        };
        let key = name.to_ascii_lowercase();
        caller_env.get(&key).or_else(|| host_map.get(&key)).copied()
    };
    let require_host_family =
        |arg: &Argument<'_>, want_v4: bool, flow_label: &str| -> Result<(), CompilerError> {
            let Some(host) = resolve_host(arg) else {
                return Ok(());
            };
            match host_ip_family(host) {
                Some(is_v4) if is_v4 == want_v4 => Ok(()),
                Some(_) => sem_err(
                    src,
                    inv.span,
                    alloc::format!(
                        "Flow '{flow_label}' requires {} hosts, but '{}' is {}",
                        if want_v4 { "IPv4" } else { "IPv6" },
                        host.name,
                        if want_v4 { "IPv6" } else { "IPv4" }
                    ),
                ),
                None => sem_err(
                    src,
                    inv.span,
                    alloc::format!(
                        "Flow '{flow_label}' requires an '{}' field on host '{}'",
                        if want_v4 { "ipv4" } else { "ipv6" },
                        host.name
                    ),
                ),
            }
        };

    match lower.as_str() {
        "arpresolve" if inv.args.len() == 2 => {
            require_host_family(&inv.args[0], true, "arpresolve")?;
            require_host_family(&inv.args[1], true, "arpresolve")?;
        }
        "ndpresolve" if inv.args.len() == 2 => {
            require_host_family(&inv.args[0], false, "ndpresolve")?;
            require_host_family(&inv.args[1], false, "ndpresolve")?;
        }
        "ping4" if inv.args.len() == 2 => {
            require_host_family(&inv.args[0], true, "ping4")?;
            require_host_family(&inv.args[1], true, "ping4")?;
        }
        "ping6" if inv.args.len() == 2 => {
            require_host_family(&inv.args[0], false, "ping6")?;
            require_host_family(&inv.args[1], false, "ping6")?;
        }
        "dhcpdora" if inv.args.len() == 4 => {
            require_host_family(&inv.args[0], true, "dhcpdora")?;
            require_host_family(&inv.args[1], true, "dhcpdora")?;
            if let Argument::Ip(ip) = inv.args[2]
                && !ip.is_ipv4()
            {
                return sem_err(
                    src,
                    inv.span,
                    "Flow 'dhcpdora' requires an IPv4 offeredip argument",
                );
            }
            if let Argument::Ip(mask) = inv.args[3]
                && !super::config::is_valid_ipv4_netmask(mask)
            {
                return sem_err(
                    src,
                    inv.span,
                    alloc::format!("Invalid netmask '{mask}' passed to 'dhcpdora'"),
                );
            }
        }
        "dhcpsarr" if inv.args.len() == 3 => {
            require_host_family(&inv.args[0], false, "dhcpsarr")?;
            require_host_family(&inv.args[1], false, "dhcpsarr")?;
            if let Argument::Ip(ip) = inv.args[2]
                && !ip.is_ipv6()
            {
                return sem_err(
                    src,
                    inv.span,
                    "Flow 'dhcpsarr' requires an IPv6 offeredip argument",
                );
            }
        }
        "dnslookup4" if inv.args.len() == 4 => {
            if let Argument::Ip(ip) = inv.args[3]
                && !ip.is_ipv4()
            {
                return sem_err(
                    src,
                    inv.span,
                    "Flow 'dnslookup4' requires an IPv4 answer argument",
                );
            }
        }
        "dnslookup6" if inv.args.len() == 4 => {
            if let Argument::Ip(ip) = inv.args[3]
                && !ip.is_ipv6()
            {
                return sem_err(
                    src,
                    inv.span,
                    "Flow 'dnslookup6' requires an IPv6 answer argument",
                );
            }
        }
        _ => {}
    }
    Ok(())
}

/// Constructs a spanned [`CompilerError::SemanticError`].
#[inline]
fn sem_err<T>(
    src: &str,
    span: (usize, usize),
    message: impl Into<String>,
) -> Result<T, CompilerError> {
    Err(CompilerError::SemanticError {
        message: message.into(),
        src: src.to_string(),
        span,
    })
}

/// Maximum permitted nesting depth for recursive `flow` invocations, `repeat`, and `iterate` blocks.
const MAX_NESTING_DEPTH: usize = 64;

/// Returns `true` if `protocol` requires both endpoints to declare an `ip` address in `host`,
/// or `false` for all 34 Layer 2 protocols that can operate over MAC-only endpoints.
pub fn protocol_requires_ip(protocol: &Protocol) -> bool {
    protocol.meta().requires_ip()
}

/// Returns `true` if `protocol` supports an explicit `transport tcp|udp|sctp|dccp|udplite` modifier.
fn supports_transport_override(protocol: &Protocol, tp: TransportProto) -> bool {
    protocol.meta().supports_transport(tp)
}

/// Returns `true` if `protocol` is a Layer 7 application protocol capable of universal L4 carriers.
fn is_l7_protocol(protocol: &Protocol) -> bool {
    protocol.meta().is_l7()
}

/// Returns `true` if the frame resolves to a UDP header on the wire (explicit `udp`, UDP tunnel, or UDP L7).
fn is_udp_packet(protocol: &Protocol, transport: Option<TransportProto>) -> bool {
    if matches!(
        transport,
        Some(tp) if tp == TransportProto::Tcp || tp.is_universal_carrier()
    ) || (transport.is_none()
        && matches!(
            protocol,
            Protocol::Ngap
                | Protocol::S1ap
                | Protocol::M3ua
                | Protocol::Xnap
                | Protocol::F1ap
                | Protocol::E1ap
                | Protocol::X2ap
        ))
    {
        return false;
    }
    if matches!(
        protocol,
        Protocol::Udp
            | Protocol::Vxlan
            | Protocol::Geneve
            | Protocol::Ikev2
            | Protocol::Wireguard
            | Protocol::Rip
            | Protocol::Hsrp
            | Protocol::Bfd
            | Protocol::L2tp
            | Protocol::Lisp
            | Protocol::Glbp
            | Protocol::Gtpu
            | Protocol::Babel
            | Protocol::Capwap
            | Protocol::Openvpn
            | Protocol::Lspping
            | Protocol::Teredo
    ) {
        return true;
    }
    if transport == Some(TransportProto::Udp)
        && matches!(
            protocol,
            Protocol::Profinet | Protocol::Ethercat | Protocol::Ldp
        )
    {
        return true;
    }
    if (*protocol as usize) >= 206 {
        let meta = protocol.meta();
        return match transport {
            Some(TransportProto::Udp) => true,
            Some(_) => false,
            None => {
                matches!(
                    meta.transport,
                    crate::ast::registry::TransportClass::L3Udp
                        | crate::ast::registry::TransportClass::L3UdpOptional
                        | crate::ast::registry::TransportClass::L7Udp
                ) || (meta.transport == crate::ast::registry::TransportClass::L7DualTcpUdp
                    && !meta.default_tcp)
            }
        };
    }
    is_l7_protocol(protocol) && !crate::backend::is_tcp_protocol(protocol, transport)
}

/// Formats an internal modifier key (`SACK_PERM`, `CDP_NATIVE_VLAN`, `origin_host`) as a canonical `.frasm` keyword.
fn format_modifier_key(mod_name: &str) -> String {
    const PROTO_PREFIXES: &[&str] = &[
        "RPKIRTR_",
        "SOMEIP_",
        "DCERPC_",
        "GESRTP_",
        "MACSEC_",
        "LLMNR_",
        "PPPOE_",
        "SOCKS_",
        "ERSPAN_",
        "S7PLUS_",
        "MELSEC_",
        "C1222_",
        "ISCSI_",
        "TWAMP_",
        "L2TP_",
        "GLBP_",
        "GTPU_",
        "IPIP_",
        "SRV6_",
        "RSVP_",
        "NTLM_",
        "NBNS_",
        "HART_",
        "FINS_",
        "DOIP_",
        "ROCE_",
        "IPMI_",
        "NVME_",
        "TURN_",
        "H323_",
        "ISIS_",
        "CDP_",
        "PFC_",
        "NSH_",
        "LDP_",
        "BMP_",
        "LISP_",
        "RDP_",
        "WSD_",
        "IRC_",
        "SYN_",
        "ROC_",
        "BSAP_",
        "KNX_",
        "ECAT_",
        "VNC_",
        "PN_",
        "OCSP_",
        "PORTMAP_",
        "BITTORRENT_",
        "CFM_",
        "EIGRP_",
        "PCEP_",
        "NHRP_",
        "BABEL_",
        "CAPWAP_",
        "OPENVPN_",
        "BFD_",
        "DCCP_",
        "UDPLITE_",
        "ZABBIX_",
        "DTLS_",
        "ICAP_",
        "HSR_",
        "PRP_",
        "MRP_",
        "EPL_",
        "SERCOSIII_",
        "GPTP_",
        "RTAG_",
        "AVTP_",
        "MKA_",
        "EFMOAM_",
        "FCOE_",
        "FIP_",
        "UDLD_",
        "VTP_",
        "DTP_",
        "LSPPING_",
        "TEREDO_",
        "AMS_",
        "RTPS_",
        "DLMS_",
        "RGOOSE_",
        "PCOM_",
        "LON_",
        "ASTERIX_",
        "NBSS_",
        "NBDGM_",
        "SMB1_",
        "COLLECTD_",
        "AGENTX_",
        "KPASSWD_",
        "M3UA_",
        "SMPP_",
        "XNAP_",
        "F1AP_",
        "E1AP_",
        "X2AP_",
        "CQL_",
        "DRDA_",
        "P9_",
        "ISNS_",
        "SRT_",
        "PROXYPROTO_",
        "SLP_",
        "ZEP_",
        "MATTER_",
        "AMQP_",
        "LLDP_",
        "BGP_",
        "RADIUS_",
    ];
    match mod_name {
        "PDUTYPE" => return "PDU type".to_string(),
        "ARP_OPCODE" => return "arp opcode".to_string(),
        "ICMP_TYPE" => return "icmp type".to_string(),
        "NDP_TYPE" => return "ndp type".to_string(),
        "IGMP_TYPE" => return "igmp type".to_string(),
        "IKE_EXCHANGE" => return "ikev2 exchange".to_string(),
        "WG_TYPE" => return "wireguard type".to_string(),
        "OSPF_TYPE" => return "ospf type".to_string(),
        "BGP_TYPE" => return "bgp type".to_string(),
        "OPENFLOW_TYPE" => return "openflow type".to_string(),
        "GRE_KEY" => return "key".to_string(),
        "GRE_SEQ" => return "seq".to_string(),
        "GRE_PROTO" => return "proto".to_string(),
        "PN_DIR" => return "direction".to_string(),
        "GESRTP_PTYPE" | "ISIS_PDU_TYPE" | "PPPOE_STAGE" | "DCERPC_PDU" => {
            return "type".to_string();
        }
        "pdu_type" => return "msgtype".to_string(),
        "SOMEIP_SD_FLAGS" => return "flags".to_string(),
        "MMS_INVOKE_ID" => return "invokeid".to_string(),
        "TURN_XOR_RELAYED" => return "xorrelayedaddr".to_string(),
        "TURN_XOR_PEER" => return "xorpeeraddr".to_string(),
        "H323_RAS_ADDR" => return "rasaddr".to_string(),
        "ROCE_PSN" => return "seqnum".to_string(),
        "ROCE_MSN" => return "msgid".to_string(),
        "ROCE_VA" => return "addr".to_string(),
        "ROCE_SYNDROME" => return "status".to_string(),
        "RKEY" => return "key".to_string(),
        "DMA_LEN" => return "count".to_string(),
        "ICRC" => return "crc".to_string(),
        "WSD_ADDR" => return "addr".to_string(),
        "IRC_PREFIX" => return "prefix".to_string(),
        "IRC_TARGET" => return "target".to_string(),
        "IRC_JOIN_ARG" | "IRC_NICK_ARG" | "IRC_PRIVMSG_ARG" => return "cmd".to_string(),
        "IEC_DAT_SET" => return "datset".to_string(),
        "IEC_CONF_REV" => return "confrev".to_string(),
        "IEC_SIMULATION" => return "simulation".to_string(),
        "IEC_APPID" => return "appid".to_string(),
        "NUM_DAT_SET_ENTRIES" => return "numdatsetentries".to_string(),
        "TIME_TO_LIVE" => return "timetolive".to_string(),
        "NVME_COUNT" => return "count".to_string(),
        "TWAMP_TIMESTAMP" => return "timestamp".to_string(),
        "TWAMP_MODE" => return "mode".to_string(),
        "TWAMP_COUNT" => return "count".to_string(),
        "IPMI_CMD" => return "cmd".to_string(),
        "IPMI_REQUEST" => return "request".to_string(),
        "OBJECT_ID" | "SYN_ID" => return "id".to_string(),
        "ORIGIN_HOST" | "origin_host" => return "originhost".to_string(),
        "ORIGIN_REALM" | "origin_realm" => return "realm".to_string(),
        "api_version" => return "version".to_string(),
        "api" => return "apikey".to_string(),
        "REAL_VALUE" => return "real".to_string(),
        "CQL_QUERY_FLAG" => return "query".to_string(),
        "AMS_DST_PORT" => return "dstamsport".to_string(),
        "AMS_SRC_PORT" => return "srcamsport".to_string(),
        "DTLS_SEQ_NUM" => return "seqnum".to_string(),
        _ => {}
    }

    let mut stripped = mod_name;
    for &pfx in PROTO_PREFIXES {
        if let Some(rest) = stripped.strip_prefix(pfx) {
            stripped = rest;
            break;
        }
    }
    stripped
        .chars()
        .filter(|&c| c != '_')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Validates RFC 1035 §2.3.4 domain label (`1..=63` octets) and total domain length (`<= 253` octets).
fn validate_dns_domain(
    domain: &str,
    field_name: &str,
    src: &str,
    span: (usize, usize),
) -> Result<(), CompilerError> {
    let trimmed = domain.trim_end_matches('.');
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.len() > 253 {
        return sem_err(
            src,
            span,
            alloc::format!(
                "DNS {field_name} exceeds maximum RFC 1035 domain length of 253 octets ({} octets)",
                trimmed.len()
            ),
        );
    }
    for label in trimmed.split('.') {
        if label.is_empty() {
            return sem_err(
                src,
                span,
                alloc::format!(
                    "DNS {field_name} '{domain}' contains an empty RFC 1035 label (expected 1..=63 octets per label)"
                ),
            );
        }
        if label.len() > 63 {
            return sem_err(
                src,
                span,
                alloc::format!(
                    "DNS {field_name} label '{}' exceeds maximum RFC 1035 label length of 63 octets ({} octets)",
                    label,
                    label.len()
                ),
            );
        }
    }
    Ok(())
}

/// Validates ASN.1 BER / SMI dotted Object Identifier syntax and ITU-T X.690 root/second-arc bounds.
fn validate_snmp_oid(oid_str: &str, src: &str, span: (usize, usize)) -> Result<(), CompilerError> {
    let mut arcs = alloc::vec::Vec::new();
    for seg in oid_str.trim_start_matches('.').split('.') {
        let Ok(val) = seg.parse::<u32>() else {
            return sem_err(
                src,
                span,
                alloc::format!("Invalid OID segment '{seg}' in OID '{oid_str}'"),
            );
        };
        arcs.push(val);
    }
    if arcs.len() < 2 {
        return sem_err(
            src,
            span,
            alloc::format!("Invalid OID '{oid_str}': must contain at least 2 arcs"),
        );
    }
    if arcs[0] > 2 || (arcs[0] < 2 && arcs[1] >= 40) {
        return sem_err(
            src,
            span,
            alloc::format!("Invalid OID '{oid_str}': invalid root/second arc combination"),
        );
    }
    Ok(())
}

/// Returns the unescaped wire byte length of an AST string slice.
fn unescaped_wire_len(raw: &str) -> usize {
    super::ident::unescape_bytes(raw).map_or(raw.len(), |b| b.len())
}

/// Validates field bounds, duplicate modifiers, and cross-protocol constraints on a single [`FrameStatement`].
fn validate_frame_statement(stmt: &FrameStatement, src: &str) -> Result<(), CompilerError> {
    let proto_name = alloc::format!("{:?}", stmt.protocol).to_ascii_lowercase();

    // 1. Duplicate statement modifiers and multiple-protocol collisions
    if let Some((mod_name, span)) = stmt.duplicate_modifiers.first() {
        if mod_name == "PROTOCOL" {
            let second_proto = src
                .get(span.0..span.0.saturating_add(span.1))
                .unwrap_or("protocol");
            return sem_err(
                src,
                *span,
                alloc::format!(
                    "Multiple protocols ('{}' and '{}') on one packet line. Write only the application or transport protocol (for example: '{} ...' instead of '{} {} ...', or use 'transport tcp' / 'transport udp' when supported)",
                    proto_name,
                    second_proto,
                    second_proto,
                    proto_name,
                    second_proto
                ),
            );
        }
        return sem_err(
            src,
            *span,
            alloc::format!(
                "Duplicate statement modifier '{}'",
                format_modifier_key(mod_name)
            ),
        );
    }

    // 2. Recorded numeric field bounds (0..=255 u8, 0..=65535 u16, protocol-scoped ranges)
    if let Some((label, val, min, max, span)) = stmt.raw_bounds.first() {
        let pretty = if !label.contains(' ')
            && !label.contains('-')
            && !matches!(*label, "PCP" | "DEI" | "DSCP" | "ECN" | "TTL")
        {
            format_modifier_key(label)
        } else {
            (*label).to_string()
        };
        return sem_err(
            src,
            *span,
            alloc::format!("{pretty} {val} out of range ({min}..={max})"),
        );
    }

    if let Some((vid, span)) = stmt.raw_vlan
        && vid > 4095
    {
        return sem_err(
            src,
            span,
            alloc::format!("VLAN ID {vid} out of range (0..=4095)"),
        );
    }

    if let Some(qinq) = &stmt.l2.qinq {
        if qinq.outer_vid > 4095 {
            return sem_err(
                src,
                stmt.span,
                alloc::format!("QinQ VLAN ID {} out of range (0..=4095)", qinq.outer_vid),
            );
        }
        if let Some(iv) = qinq.inner_vid
            && iv > 4095
        {
            return sem_err(
                src,
                stmt.span,
                alloc::format!("QinQ innervlan ID {iv} out of range (0..=4095)"),
            );
        }
        if let Some(pcp) = qinq.pcp
            && pcp > 7
        {
            return sem_err(
                src,
                stmt.span,
                alloc::format!("PCP {pcp} out of range (0..=7)"),
            );
        }
        if let Some(dei) = qinq.dei
            && dei > 1
        {
            return sem_err(
                src,
                stmt.span,
                alloc::format!("DEI {dei} out of range (0..=1)"),
            );
        }
    }

    if let Some(vlan) = &stmt.l2.vlan {
        if vlan.vid > 4095 {
            return sem_err(
                src,
                stmt.span,
                alloc::format!("VLAN ID {} out of range (0..=4095)", vlan.vid),
            );
        }
        if let Some(pcp) = vlan.pcp
            && pcp > 7
        {
            return sem_err(
                src,
                stmt.span,
                alloc::format!("PCP {pcp} out of range (0..=7)"),
            );
        }
        if let Some(dei) = vlan.dei
            && dei > 1
        {
            return sem_err(
                src,
                stmt.span,
                alloc::format!("DEI {dei} out of range (0..=1)"),
            );
        }
    }

    if stmt.l2.qinq.is_some() && stmt.l2.vlan.is_some() {
        return sem_err(
            src,
            stmt.raw_vlan
                .map(|(_, s)| s)
                .or(stmt.raw_qinq_span)
                .unwrap_or(stmt.span),
            "Invalid L2 combination: cannot specify both 'qinq' and 'vlan' on the same frame — use 'qinq <outer> innervlan <inner>'",
        );
    }

    if let Some(span) = stmt.raw_inner_vlan_span
        && stmt.l2.qinq.is_none()
    {
        return sem_err(
            src,
            span,
            "Orphan 'innervlan' modifier requires 'qinq <outer>' on the same frame",
        );
    }

    if let Some(span) = stmt.raw_pcp_span
        && stmt.l2.vlan.is_none()
        && stmt.l2.qinq.is_none()
    {
        return sem_err(
            src,
            span,
            "Orphan 'pcp' modifier requires 'vlan <id>' or 'qinq <outer>' on the same frame",
        );
    }

    if let Some(span) = stmt.raw_dei_span
        && stmt.l2.vlan.is_none()
        && stmt.l2.qinq.is_none()
    {
        return sem_err(
            src,
            span,
            "Orphan 'dei' modifier requires 'vlan <id>' or 'qinq <outer>' on the same frame",
        );
    }

    if let Some(span) = stmt.raw_mpls_sub_span
        && stmt.l2.mpls_stack.is_empty()
    {
        return sem_err(
            src,
            span,
            "Orphan MPLS modifier ('exp'/'bos'/'mplsttl') requires 'mpls <label>' on the same frame",
        );
    }

    for mpls in &stmt.l2.mpls_stack {
        if mpls.label > 0xF_FFFF {
            return sem_err(
                src,
                stmt.span,
                alloc::format!(
                    "MPLS label {} out of range (0..=1048575 / 0xFFFFF)",
                    mpls.label
                ),
            );
        }
        if let Some(exp) = mpls.exp
            && exp > 7
        {
            return sem_err(
                src,
                stmt.span,
                alloc::format!("MPLS exp {exp} out of range (0..=7)"),
            );
        }
        if let Some(bos) = mpls.bos
            && bos > 1
        {
            return sem_err(
                src,
                stmt.span,
                alloc::format!("MPLS bos {bos} out of range (0..=1)"),
            );
        }
    }

    if let Some((fo, span)) = stmt.raw_frag_offset
        && fo > 8191
    {
        return sem_err(
            src,
            span,
            alloc::format!("fragoffset {fo} out of range (0..=8191)"),
        );
    }

    if let Some((dscp, span)) = stmt.raw_dscp
        && dscp > 63
    {
        return sem_err(
            src,
            span,
            alloc::format!("DSCP {dscp} out of range (0..=63)"),
        );
    }

    if let Some((ecn, span)) = stmt.raw_ecn
        && ecn > 3
    {
        return sem_err(src, span, alloc::format!("ECN {ecn} out of range (0..=3)"));
    }

    if let Some((ttl, span)) = stmt.raw_ttl {
        if stmt.protocol == Protocol::Lldp {
            if ttl > 65535 {
                return sem_err(
                    src,
                    span,
                    alloc::format!("LLDP ttl {ttl} out of range (0..=65535)"),
                );
            }
        } else if stmt.protocol == Protocol::Nsh {
            if ttl > 63 {
                return sem_err(
                    src,
                    span,
                    alloc::format!("NSH ttl {ttl} out of range (0..=63)"),
                );
            }
        } else if ttl > 255 {
            return sem_err(
                src,
                span,
                alloc::format!("TTL {ttl} out of range (0..=255)"),
            );
        }
    }

    if let Some((flowlabel, span)) = stmt.raw_flowlabel
        && flowlabel > 0xF_FFFF
    {
        return sem_err(
            src,
            span,
            alloc::format!("FLOWLABEL {flowlabel} out of range (0..=1048575 / 0xFFFFF)"),
        );
    }

    if let Some(gt) = stmt.gen_trap
        && gt > 6
    {
        return sem_err(
            src,
            stmt.raw_gentrap_span.unwrap_or(stmt.span),
            alloc::format!("GENTRAP {gt} out of range (0..=6)"),
        );
    }

    if stmt.protocol == Protocol::Hsrp
        && let Some((ht, span)) = stmt.raw_hellotime
        && ht > 255
    {
        return sem_err(
            src,
            span,
            alloc::format!("HSRP hellotime {ht} out of range (0..=255)"),
        );
    }

    match &stmt.protocol_spec {
        Some(ProtocolSpec::Syslog(syslog)) => {
            if let Some(fac) = syslog.facility
                && fac > 23
            {
                return sem_err(
                    src,
                    stmt.span,
                    alloc::format!("Syslog facility {fac} out of range (0..=23)"),
                );
            }
            if let Some(sev) = syslog.severity
                && sev > 7
            {
                return sem_err(
                    src,
                    stmt.span,
                    alloc::format!("Syslog severity {sev} out of range (0..=7)"),
                );
            }
        }
        Some(ProtocolSpec::Dns(dns) | ProtocolSpec::Mdns(dns)) => {
            validate_dns_record_domains(
                dns.qname,
                dns.qtype,
                dns.rdata,
                &dns.rdata_list,
                src,
                stmt.span,
            )?;
        }
        Some(ProtocolSpec::Doh(doh)) => {
            validate_dns_record_domains(
                doh.qname,
                doh.qtype,
                doh.rdata,
                &doh.rdata_list,
                src,
                stmt.span,
            )?;
        }
        Some(ProtocolSpec::Llmnr(llmnr)) => {
            validate_dns_record_domains(
                llmnr.qname,
                llmnr.qtype,
                llmnr.rdata,
                &llmnr.rdata_list,
                src,
                stmt.span,
            )?;
        }
        Some(ProtocolSpec::Rtps(rtps)) => {
            if let Some(ref gp) = rtps.guid_prefix
                && gp.len() != 12
            {
                return sem_err(
                    src,
                    stmt.span,
                    alloc::format!(
                        "Invalid RTPS guidprefix length: expected 12 bytes (24 hex digits), got {} bytes",
                        gp.len()
                    ),
                );
            }
        }
        Some(ProtocolSpec::Lldp(lldp)) => {
            for (name, val, max_len) in [
                ("chassisid", lldp.chassis_id, 510usize),
                ("portid", lldp.port_id, 510usize),
                ("sysname", lldp.sysname, 511usize),
                ("sysdesc", lldp.sysdesc, 511usize),
            ] {
                if let Some(s) = val {
                    let len = unescaped_wire_len(s);
                    if len > max_len {
                        return sem_err(
                            src,
                            stmt.span,
                            alloc::format!(
                                "LLDP {name} length ({len} bytes) exceeds 9-bit TLV limit of {max_len} bytes"
                            ),
                        );
                    }
                }
            }
        }
        Some(ProtocolSpec::Radius(radius)) => {
            for (name, val) in [
                ("user", radius.user),
                ("callingid", radius.calling_id),
                ("calledid", radius.called_id),
                ("hostname", radius.hostname),
            ] {
                if let Some(s) = val {
                    let len = unescaped_wire_len(s);
                    if len > 253 {
                        return sem_err(
                            src,
                            stmt.span,
                            alloc::format!(
                                "RADIUS {name} length ({len} bytes) exceeds 8-bit AVP limit of 253 bytes"
                            ),
                        );
                    }
                }
            }
        }
        Some(ProtocolSpec::Agentx(agentx)) => {
            if let Some(oid) = agentx.oid {
                validate_snmp_oid(oid, src, stmt.span)?;
            }
        }
        Some(ProtocolSpec::Ngap(ngap)) => {
            if let Some(ref pdu) = ngap.nas_pdu
                && pdu.len() > 0x3FFF
            {
                return sem_err(
                    src,
                    stmt.span,
                    alloc::format!(
                        "NGAP naspdu length ({} bytes) exceeds 16,383-byte ITU-T X.691 APER IE limit",
                        pdu.len()
                    ),
                );
            }
            if let Some(name) = ngap.ran_name
                && unescaped_wire_len(name) > 0x3FFF
            {
                return sem_err(
                    src,
                    stmt.span,
                    "NGAP ranname exceeds 16,383-byte ITU-T X.691 APER IE limit",
                );
            }
        }
        Some(ProtocolSpec::S1ap(s1ap)) => {
            if let Some(ref pdu) = s1ap.nas_pdu
                && pdu.len() > 0x3FFF
            {
                return sem_err(
                    src,
                    stmt.span,
                    alloc::format!(
                        "S1AP naspdu length ({} bytes) exceeds 16,383-byte ITU-T X.691 APER IE limit",
                        pdu.len()
                    ),
                );
            }
            if let Some(name) = s1ap.enb_name
                && unescaped_wire_len(name) > 0x3FFF
            {
                return sem_err(
                    src,
                    stmt.span,
                    "S1AP enbname exceeds 16,383-byte ITU-T X.691 APER IE limit",
                );
            }
        }
        Some(ProtocolSpec::F1ap(f1ap)) => {
            if let Some(name) = f1ap.gnb_du_name
                && unescaped_wire_len(name) > 0x3FFF
            {
                return sem_err(
                    src,
                    stmt.span,
                    "F1AP gnbduname exceeds 16,383-byte ITU-T X.691 APER IE limit",
                );
            }
        }
        Some(ProtocolSpec::E1ap(e1ap)) => {
            if let Some(name) = e1ap.gnb_cu_up_name
                && unescaped_wire_len(name) > 0x3FFF
            {
                return sem_err(
                    src,
                    stmt.span,
                    "E1AP gnbcuupname exceeds 16,383-byte ITU-T X.691 APER IE limit",
                );
            }
        }
        _ => {}
    }

    /// Validates `qname` and domain-valued `rdata` targets for DNS-family specs.
    fn validate_dns_record_domains(
        qname: Option<&str>,
        qtype: Option<&str>,
        rdata: Option<&str>,
        rdata_list: &[&str],
        src: &str,
        span: (usize, usize),
    ) -> Result<(), CompilerError> {
        if let Some(record_qname) = qname {
            validate_dns_domain(record_qname, "qname", src, span)?;
        }
        let record_qtype = qtype.unwrap_or("A");
        let rdatas: &[&str] = if !rdata_list.is_empty() {
            rdata_list
        } else {
            rdata.as_slice()
        };
        for &record_rdata in rdatas {
            if record_qtype.eq_ignore_ascii_case("NS")
                || record_qtype.eq_ignore_ascii_case("CNAME")
                || record_qtype.eq_ignore_ascii_case("PTR")
            {
                validate_dns_domain(record_rdata, "rdata", src, span)?;
            } else if record_qtype.eq_ignore_ascii_case("MX") {
                let target = record_rdata
                    .split_whitespace()
                    .last()
                    .unwrap_or(record_rdata);
                validate_dns_domain(target, "rdata", src, span)?;
            }
        }
        Ok(())
    }

    // 3. Duplicate TCP flags & payload exclusivity
    let mut seen_flags = HashSet::new();
    for flag in &stmt.flags {
        if !seen_flags.insert(flag) {
            let flag_name = alloc::format!("{:?}", flag).to_ascii_lowercase();
            return sem_err(
                src,
                stmt.span,
                alloc::format!(
                    "Duplicate statement modifier: TCP flag '{flag_name}' specified multiple times"
                ),
            );
        }
    }

    if (stmt.payload.is_some() || stmt.payload_bytes.is_some()) && stmt.hex_payload.is_some() {
        return sem_err(
            src,
            stmt.span,
            "Duplicate statement modifier: cannot specify both 'payload' and 'hexpayload'",
        );
    }

    // 4. Cross-protocol transport, TCP-only flags/options, nop, UDP nochecksum, and SNMP checks
    if let Some(transport) = stmt.l4.transport
        && !supports_transport_override(&stmt.protocol, transport)
    {
        let message = match transport {
            TransportProto::Sctp | TransportProto::Dccp | TransportProto::Udplite => {
                let name = match transport {
                    TransportProto::Sctp => "sctp",
                    TransportProto::Dccp => "dccp",
                    TransportProto::Udplite => "udplite",
                    TransportProto::Tcp | TransportProto::Udp => unreachable!(),
                };
                alloc::format!(
                    "Invalid cross-protocol modifier: 'transport {name}' is only supported on Layer 7 application protocols, not '{proto_name}'"
                )
            }
            TransportProto::Tcp | TransportProto::Udp => alloc::format!(
                "Invalid cross-protocol modifier: 'transport' is only supported on multi-transport protocols ({}; and 'transport udp' on profinet, ethercat, l2tp), not '{proto_name}'",
                crate::ast::registry::dual_transport_protocol_list()
            ),
        };
        return sem_err(src, stmt.span, message);
    }

    if stmt.l4.no_checksum && !is_udp_packet(&stmt.protocol, stmt.l4.transport) {
        return sem_err(
            src,
            stmt.raw_no_checksum_span.unwrap_or(stmt.span),
            alloc::format!(
                "Invalid cross-protocol modifier: 'nochecksum' is only supported on UDP packets, not '{proto_name}'"
            ),
        );
    }

    if let Some(span) = stmt.raw_nop_span
        && stmt.protocol != Protocol::Ethernetip
    {
        return sem_err(
            src,
            span,
            alloc::format!(
                "Invalid cross-protocol modifier: 'nop' cannot be used with '{proto_name}'"
            ),
        );
    }

    let is_tcp = !stmt
        .l4
        .transport
        .is_some_and(TransportProto::is_universal_carrier)
        && !(stmt.l4.transport.is_none()
            && matches!(
                stmt.protocol,
                Protocol::Ngap
                    | Protocol::S1ap
                    | Protocol::M3ua
                    | Protocol::Xnap
                    | Protocol::F1ap
                    | Protocol::E1ap
                    | Protocol::X2ap
            ))
        && crate::backend::is_tcp_protocol(&stmt.protocol, stmt.l4.transport);
    if !is_tcp {
        if !stmt.flags.is_empty() {
            return sem_err(
                src,
                stmt.span,
                alloc::format!(
                    "Invalid cross-protocol modifier: TCP flags cannot be used with '{proto_name}'"
                ),
            );
        }
        if stmt.l4.tcp_options.is_some() {
            return sem_err(
                src,
                stmt.span,
                alloc::format!(
                    "Invalid cross-protocol modifier: TCP options (mss, wscale, sackperm, tsval, tsecr, tcpao, mptcp) cannot be used with '{proto_name}'"
                ),
            );
        }
        let allows_seq = matches!(
            stmt.l4.transport,
            Some(TransportProto::Sctp | TransportProto::Dccp)
        ) || matches!(
            stmt.protocol,
            Protocol::Sctp
                | Protocol::Dccp
                | Protocol::Ngap
                | Protocol::S1ap
                | Protocol::M3ua
                | Protocol::Xnap
                | Protocol::F1ap
                | Protocol::E1ap
                | Protocol::X2ap
                | Protocol::Icmp
                | Protocol::Gre
                | Protocol::Ipsec
                | Protocol::Esp
                | Protocol::Ah
                | Protocol::Rtp
                | Protocol::Mavlink
                | Protocol::Udpencap
                | Protocol::Sflow
                | Protocol::Netflow
                | Protocol::Ipfix
        );
        let allows_ack = stmt.protocol == Protocol::Dccp;
        if (!allows_ack && (stmt.ack_num.is_some() || stmt.l4.dccp_ack48.is_some()))
            || stmt.win.is_some()
            || stmt.urgent.is_some()
            || (stmt.seq.is_some() && !allows_seq)
        {
            return sem_err(
                src,
                stmt.span,
                alloc::format!(
                    "Invalid cross-protocol modifier: 'seq'/'acknum'/'win' cannot be used with '{proto_name}'"
                ),
            );
        }
    }

    let is_sctp_carrier = stmt.protocol == Protocol::Sctp
        || stmt.l4.transport == Some(TransportProto::Sctp)
        || (stmt.l4.transport.is_none() && stmt.protocol.meta().is_native_sctp());
    if !is_sctp_carrier && (stmt.l4.sctp_params.is_some() || stmt.raw_tsn_span.is_some()) {
        return sem_err(
            src,
            stmt.raw_tsn_span.unwrap_or(stmt.span),
            alloc::format!(
                "Invalid cross-protocol modifier: SCTP modifiers ('vtag', 'stream', 'ssn', 'ppid', 'tsn', 'chunk') require 'sctp' or 'transport sctp', not '{proto_name}'"
            ),
        );
    }
    if let Some(ref sctp) = stmt.l4.sctp_params
        && let Some(ref raw_chunk) = sctp.chunk
    {
        if stmt.protocol != Protocol::Sctp {
            return sem_err(
                src,
                stmt.span,
                alloc::format!(
                    "Invalid cross-protocol modifier: SCTP 'chunk' is only supported on standalone 'sctp' packets, not '{proto_name}'"
                ),
            );
        }
        let norm: String = raw_chunk
            .trim()
            .chars()
            .filter(|&c| c != '_' && c != '-')
            .map(|c| c.to_ascii_uppercase())
            .collect();
        if !matches!(
            norm.as_str(),
            "DATA"
                | "INIT"
                | "INITACK"
                | "SACK"
                | "HEARTBEAT"
                | "HEARTBEATACK"
                | "ABORT"
                | "SHUTDOWN"
                | "SHUTDOWNACK"
                | "SHUTDOWNCOMPLETE"
                | "COOKIEECHO"
                | "COOKIEACK"
        ) {
            return sem_err(
                src,
                stmt.span,
                alloc::format!("Unknown SCTP chunk type '{raw_chunk}'"),
            );
        }
    }

    let is_dccp_carrier =
        stmt.protocol == Protocol::Dccp || stmt.l4.transport == Some(TransportProto::Dccp);
    if !is_dccp_carrier && (stmt.l4.ccval.is_some() || stmt.l4.cscov.is_some()) {
        return sem_err(
            src,
            stmt.span,
            alloc::format!(
                "Invalid cross-protocol modifier: DCCP modifiers ('ccval', 'cscov') require 'dccp' or 'transport dccp', not '{proto_name}'"
            ),
        );
    }
    if is_dccp_carrier {
        if let Some(v) = stmt.l4.ccval
            && v > 15
        {
            return sem_err(
                src,
                stmt.span,
                alloc::format!("Invalid DCCP modifier: 'ccval {v}' must be 0..=15"),
            );
        }
        if let Some(v) = stmt.l4.cscov
            && v > 15
        {
            return sem_err(
                src,
                stmt.span,
                alloc::format!("Invalid DCCP modifier: 'cscov {v}' must be 0..=15"),
            );
        }
        if let Some(seq) = stmt.l4.dccp_seq48
            && seq > 0xFFFF_FFFF_FFFF
        {
            return sem_err(
                src,
                stmt.span,
                alloc::format!("Invalid DCCP sequence number: {seq} exceeds 48-bit limit"),
            );
        }
        if let Some(ack) = stmt.l4.dccp_ack48
            && ack > 0xFFFF_FFFF_FFFF
        {
            return sem_err(
                src,
                stmt.span,
                alloc::format!("Invalid DCCP acknowledgement number: {ack} exceeds 48-bit limit"),
            );
        }
    }

    let is_udplite_carrier =
        stmt.protocol == Protocol::Udplite || stmt.l4.transport == Some(TransportProto::Udplite);
    if !is_udplite_carrier && stmt.l4.coverage.is_some() {
        return sem_err(
            src,
            stmt.span,
            alloc::format!(
                "Invalid cross-protocol modifier: UDP-Lite 'coverage' requires 'udplite' or 'transport udplite', not '{proto_name}'"
            ),
        );
    }
    if let Some(cov) = stmt.l4.coverage
        && (1..=7).contains(&cov)
    {
        return sem_err(
            src,
            stmt.span,
            alloc::format!(
                "Invalid UDP-Lite checksum coverage {cov}: must be 0 (full packet) or >= 8 bytes"
            ),
        );
    }

    match stmt.protocol {
        Protocol::Udp | Protocol::Tcp => {
            if stmt.community.is_some()
                || stmt.user.is_some()
                || stmt.oid.is_some()
                || stmt.pdu_type.is_some()
                || !stmt.varbinds.is_empty()
            {
                return sem_err(
                    src,
                    stmt.span,
                    alloc::format!(
                        "Invalid cross-protocol modifier: SNMP fields cannot be used with '{proto_name}'"
                    ),
                );
            }
        }
        Protocol::Snmp1 => {
            if stmt.user.is_some()
                || stmt.engine_id.is_some()
                || stmt.auth.is_some()
                || stmt.priv_param.is_some()
            {
                return sem_err(
                    src,
                    stmt.span,
                    "Invalid cross-protocol modifier: SNMPv3 USM fields cannot be used with 'snmp1'",
                );
            }
            if matches!(
                stmt.pdu_type,
                Some(SnmpPduType::GetBulk | SnmpPduType::Inform | SnmpPduType::Report)
            ) {
                return sem_err(
                    src,
                    stmt.span,
                    "Invalid cross-protocol modifier: 'getbulk', 'inform', and 'report' are not supported in 'snmp1'",
                );
            }
            if stmt
                .varbinds
                .iter()
                .any(|vb| matches!(vb.val, VarBindType::Counter64(_)))
            {
                return sem_err(
                    src,
                    stmt.span,
                    "Counter64 is not supported in SNMPv1 (introduced in SNMPv2 SMIv2 RFC 2578)",
                );
            }
            if let Some(ent) = stmt.enterprise {
                validate_snmp_oid(ent, src, stmt.span)?;
            }
            if let Some(oid) = stmt.oid {
                validate_snmp_oid(oid, src, stmt.span)?;
            }
            for vb in &stmt.varbinds {
                validate_snmp_oid(vb.oid, src, stmt.span)?;
                if let VarBindType::OidVal(ov) = vb.val {
                    validate_snmp_oid(ov, src, stmt.span)?;
                }
            }
        }
        Protocol::Snmp2 => {
            if stmt.enterprise.is_some()
                || stmt.agent_ip.is_some()
                || stmt.gen_trap.is_some()
                || stmt.spec_trap.is_some()
            {
                return sem_err(
                    src,
                    stmt.span,
                    "Invalid cross-protocol modifier: SNMPv1 trap fields cannot be used with 'snmp2'",
                );
            }
            if stmt.user.is_some()
                || stmt.engine_id.is_some()
                || stmt.auth.is_some()
                || stmt.priv_param.is_some()
            {
                return sem_err(
                    src,
                    stmt.span,
                    "Invalid cross-protocol modifier: SNMPv3 USM fields cannot be used with 'snmp2'",
                );
            }
            if let Some(oid) = stmt.oid {
                validate_snmp_oid(oid, src, stmt.span)?;
            }
            for vb in &stmt.varbinds {
                validate_snmp_oid(vb.oid, src, stmt.span)?;
                if let VarBindType::OidVal(ov) = vb.val {
                    validate_snmp_oid(ov, src, stmt.span)?;
                }
            }
        }
        Protocol::Snmp3 => {
            if stmt.enterprise.is_some()
                || stmt.agent_ip.is_some()
                || stmt.gen_trap.is_some()
                || stmt.spec_trap.is_some()
            {
                return sem_err(
                    src,
                    stmt.span,
                    "Invalid cross-protocol modifier: SNMPv1 trap fields cannot be used with 'snmp3'",
                );
            }
            if stmt.community.is_some() {
                return sem_err(
                    src,
                    stmt.span,
                    "Invalid cross-protocol modifier: 'community' cannot be used with 'snmp3' (use 'user')",
                );
            }
            if let Some(eid) = stmt.engine_id {
                let hex = eid
                    .strip_prefix("0x")
                    .or_else(|| eid.strip_prefix("0X"))
                    .unwrap_or(eid);
                if hex.is_empty()
                    || !hex.len().is_multiple_of(2)
                    || !hex.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return sem_err(
                        src,
                        stmt.span,
                        alloc::format!(
                            "Invalid SNMPv3 engineid '{eid}': expected a non-empty even-length hexadecimal string (for example: engineid \"8000000001\")"
                        ),
                    );
                }
            }
            if let Some((_, pass)) = &stmt.auth
                && pass.is_empty()
            {
                return sem_err(
                    src,
                    stmt.span,
                    "SNMPv3 authentication password cannot be empty",
                );
            }
            if let Some((_, pass)) = &stmt.priv_param
                && pass.is_empty()
            {
                return sem_err(src, stmt.span, "SNMPv3 privacy password cannot be empty");
            }
            if stmt.auth.is_none() && stmt.priv_param.is_some() {
                return sem_err(
                    src,
                    stmt.span,
                    "SNMPv3 does not support privacy without authentication (noAuthPriv)",
                );
            }
            if let Some(oid) = stmt.oid {
                validate_snmp_oid(oid, src, stmt.span)?;
            }
            for vb in &stmt.varbinds {
                validate_snmp_oid(vb.oid, src, stmt.span)?;
                if let VarBindType::OidVal(ov) = vb.val {
                    validate_snmp_oid(ov, src, stmt.span)?;
                }
            }
        }
        Protocol::Tls => {
            if let Some(ProtocolSpec::Tls(spec)) = &stmt.protocol_spec
                && let Some(ks) = spec.keyshare
            {
                let lower = ks.to_ascii_lowercase();
                if !matches!(
                    lower.as_str(),
                    "x25519"
                        | "x25519mlkem768"
                        | "secp256r1mlkem768"
                        | "secp384r1mlkem1024"
                        | "mlkem768"
                        | "mlkem1024"
                ) {
                    return sem_err(
                        src,
                        stmt.span,
                        alloc::format!(
                            "Invalid tls keyshare group '{ks}'; expected one of: x25519, x25519mlkem768, secp256r1mlkem768, secp384r1mlkem1024, mlkem768, mlkem1024"
                        ),
                    );
                }
            }
        }
        Protocol::Gopherplus => {
            if let Some(ProtocolSpec::Gopherplus(spec)) = &stmt.protocol_spec
                && let Some(flag) = spec.plusflag
                && !matches!(flag.as_bytes().first(), Some(b'+' | b'$' | b'!'))
            {
                return sem_err(
                    src,
                    stmt.span,
                    alloc::format!(
                        "Invalid gopherplus plusflag '{flag}'; must start with '+', '$', or '!'"
                    ),
                );
            }
        }
        Protocol::Afp => {
            if let Some(ProtocolSpec::Afp(spec)) = &stmt.protocol_spec
                && let Some(cmd) = spec.dsicmd
                && !matches!(cmd, 2 | 6)
            {
                return sem_err(
                    src,
                    stmt.span,
                    alloc::format!(
                        "Invalid afp dsicmd {cmd}; AFP over DSI requires command 2 (DSICommand) or 6 (DSIWrite) — use 'dsi' for control commands"
                    ),
                );
            }
        }
        _ => {}
    }

    Ok(())
}

/// Validates IP presence and IPv4/IPv6 address family homogeneity between `caller_host` and `callee_host`.
fn validate_statement_endpoints(
    stmt: &FrameStatement,
    caller_host: &HostDef,
    callee_host: &HostDef,
    src: &str,
) -> Result<(), CompilerError> {
    let proto_name = alloc::format!("{:?}", stmt.protocol).to_ascii_lowercase();
    if protocol_requires_ip(&stmt.protocol)
        || (matches!(
            stmt.protocol.meta().transport,
            crate::ast::registry::TransportClass::L2OptionalUdp
        ) && stmt.l4.transport == Some(TransportProto::Udp))
    {
        for h in [caller_host, callee_host] {
            if h.ip.is_none() && h.ip_spec.is_none() {
                return sem_err(
                    src,
                    stmt.span,
                    alloc::format!(
                        "Protocol '{proto_name}' requires an 'ip <address>' field on host '{}'",
                        h.name
                    ),
                );
            }
        }
    }

    let caller_v4 = host_ip_family(caller_host);
    let callee_v4 = host_ip_family(callee_host);
    if let (Some(c4), Some(d4)) = (caller_v4, callee_v4)
        && c4 != d4
    {
        let ip1 = caller_host.ip.map_or_else(
            || {
                if c4 {
                    "random ipv4".to_string()
                } else {
                    "random ipv6".to_string()
                }
            },
            |ip| ip.to_string(),
        );
        let ip2 = callee_host.ip.map_or_else(
            || {
                if d4 {
                    "random ipv4".to_string()
                } else {
                    "random ipv6".to_string()
                }
            },
            |ip| ip.to_string(),
        );
        return sem_err(
            src,
            stmt.span,
            alloc::format!(
                "Mixed IPv4 and IPv6 endpoints in statement: '{}' ({ip1}) and '{}' ({ip2})",
                caller_host.name,
                callee_host.name
            ),
        );
    }

    if let Some(is_v4) = caller_v4 {
        let ip1_label = caller_host.ip.map_or_else(
            || {
                if is_v4 {
                    "random ipv4".to_string()
                } else {
                    "random ipv6".to_string()
                }
            },
            |ip| ip.to_string(),
        );
        if stmt.l3.df && !is_v4 {
            return sem_err(
                src,
                stmt.raw_df_span.unwrap_or(stmt.span),
                alloc::format!(
                    "Invalid L3 modifier: 'df' (Don't Fragment) only applies to IPv4, not IPv6 host '{}'",
                    caller_host.name
                ),
            );
        }
        if let Some(ipid) = stmt.l3.ipid
            && is_v4
            && ipid > u32::from(u16::MAX)
        {
            return sem_err(
                src,
                stmt.span,
                alloc::format!(
                    "Invalid IPv4 ipid 0x{ipid:x} on host '{}' (IPv4 Identification must be 0..=65535; 32-bit ipid is IPv6-only)",
                    caller_host.name
                ),
            );
        }
        if stmt.raw_flowlabel.is_some() && is_v4 {
            return sem_err(
                src,
                stmt.raw_flowlabel.map(|(_, s)| s).unwrap_or(stmt.span),
                alloc::format!(
                    "Invalid L3 modifier: 'flowlabel' only applies to IPv6, not IPv4 host '{}'",
                    caller_host.name
                ),
            );
        }
        if stmt.l3.bad_ip_checksum && !is_v4 {
            return sem_err(
                src,
                stmt.raw_bad_ip_checksum_span.unwrap_or(stmt.span),
                alloc::format!(
                    "Invalid L3 modifier: 'badipchecksum' only applies to IPv4 (IPv6 headers have no IP checksum) on host '{}'",
                    caller_host.name
                ),
            );
        }
        let meta = crate::ast::registry::protocol_meta(stmt.protocol);
        match stmt.protocol {
            Protocol::Igmp if !is_v4 => {
                return sem_err(
                    src,
                    stmt.span,
                    alloc::format!(
                        "Protocol 'igmp' requires IPv4 endpoints ('{}' is IPv6 {ip1_label}); use 'mld' for IPv6 multicast",
                        caller_host.name
                    ),
                );
            }
            Protocol::Ndp if is_v4 => {
                return sem_err(
                    src,
                    stmt.span,
                    alloc::format!(
                        "Protocol 'ndp' requires IPv6 endpoints ('{}' is IPv4 {ip1_label}); use 'arp' for IPv4 address resolution",
                        caller_host.name
                    ),
                );
            }
            Protocol::Mld if is_v4 => {
                return sem_err(
                    src,
                    stmt.span,
                    alloc::format!(
                        "Protocol 'mld' requires IPv6 endpoints ('{}' is IPv4 {ip1_label}); use 'igmp' for IPv4 multicast",
                        caller_host.name
                    ),
                );
            }
            _ if meta.is_ipv4_only() && !is_v4 => {
                return sem_err(
                    src,
                    stmt.span,
                    alloc::format!(
                        "Protocol '{}' requires IPv4 endpoints ('{}' is IPv6 {ip1_label})",
                        meta.keyword,
                        caller_host.name
                    ),
                );
            }
            _ if meta.is_ipv6_only() && is_v4 => {
                return sem_err(
                    src,
                    stmt.span,
                    alloc::format!(
                        "Protocol '{}' requires IPv6 endpoints ('{}' is IPv4 {ip1_label})",
                        meta.keyword,
                        caller_host.name
                    ),
                );
            }
            _ => {}
        }
    }

    if stmt.protocol == Protocol::Arp
        && matches!(
            (caller_v4, callee_v4),
            (Some(false), None) | (None, Some(false))
        )
    {
        return sem_err(
            src,
            stmt.span,
            alloc::format!(
                "Mixed IPv4 and IPv6 endpoints in ARP statement: '{}' and '{}'",
                caller_host.name,
                callee_host.name
            ),
        );
    }

    Ok(())
}

/// Validates that an endpoint inside a `flow` matches one of the flow's declared parameters
/// or an unshadowed global `host` declaration.
fn validate_flow_endpoint(
    role: &str,
    ep: &Spanned<&str>,
    flow_name: &str,
    seen_params: &HashSet<String>,
    host_map: &HashMap<String, &HostDef>,
    stmt_span: (usize, usize),
    src: &str,
) -> Result<(), CompilerError> {
    let key = ep.node.to_ascii_lowercase();
    if seen_params.contains(&key) || host_map.contains_key(&key) {
        return Ok(());
    }
    sem_err(
        src,
        stmt_span,
        alloc::format!(
            "Unknown {role} endpoint '{}' in flow '{flow_name}'",
            ep.node
        ),
    )
}

/// Validates statements inside a [`FlowDef::body`] recursively (`frame`, `invocation`, `repeat`,
/// `iterate`, and `sweep`).
#[allow(
    clippy::too_many_arguments,
    reason = "threaded validation context avoids extra wrapper allocation"
)]
fn validate_flow_body(
    items: &[FlowStatement],
    flow_name: &str,
    seen_params: &HashSet<String>,
    host_map: &HashMap<String, &HostDef>,
    flow_map: &HashMap<String, &FlowDef>,
    depth: usize,
    in_sweep: bool,
    implicit_sweep: bool,
    allow_external: bool,
    src: &str,
) -> Result<(), CompilerError> {
    for item in items {
        match item {
            FlowStatement::Frame(stmt) => {
                validate_frame_statement(stmt, src)?;
                validate_frame_bindings(stmt, in_sweep, implicit_sweep, src)?;
                if !allow_external {
                    validate_flow_endpoint(
                        "caller",
                        &stmt.caller,
                        flow_name,
                        seen_params,
                        host_map,
                        stmt.span,
                        src,
                    )?;
                    validate_flow_endpoint(
                        "callee",
                        &stmt.callee,
                        flow_name,
                        seen_params,
                        host_map,
                        stmt.span,
                        src,
                    )?;
                }
            }
            FlowStatement::Invocation(inv) => {
                validate_invocation_ranges(inv, in_sweep, implicit_sweep, src)?;
                if allow_external {
                    continue;
                }
                let Some(callee_flow) = flow_map.get(&inv.name.to_ascii_lowercase()) else {
                    return sem_err(
                        src,
                        inv.span,
                        alloc::format!("Undefined flow: '{}'", inv.name),
                    );
                };
                if callee_flow.params.len() != inv.args.len() {
                    return sem_err(
                        src,
                        inv.span,
                        alloc::format!(
                            "Flow '{}' expects {} arguments, got {}",
                            callee_flow.name,
                            callee_flow.params.len(),
                            inv.args.len()
                        ),
                    );
                }
                for arg in &inv.args {
                    match arg {
                        Argument::Variable(arg_name) => {
                            let arg_key = arg_name.to_ascii_lowercase();
                            if !seen_params.contains(&arg_key) && !host_map.contains_key(&arg_key) {
                                return sem_err(
                                    src,
                                    inv.span,
                                    alloc::format!(
                                        "Undefined host or parameter '{}' passed to flow '{}' inside flow '{}'",
                                        arg_name,
                                        callee_flow.name,
                                        flow_name
                                    ),
                                );
                            }
                        }
                        Argument::Range { start, end, .. } => {
                            for bound in [start.as_ref(), end.as_ref()] {
                                if let Argument::Variable(arg_name) = bound {
                                    let arg_key = arg_name.to_ascii_lowercase();
                                    if !seen_params.contains(&arg_key)
                                        && !host_map.contains_key(&arg_key)
                                    {
                                        return sem_err(
                                            src,
                                            inv.span,
                                            alloc::format!(
                                                "Undefined parameter '{}' in range passed to flow '{}' inside flow '{}'",
                                                arg_name,
                                                callee_flow.name,
                                                flow_name
                                            ),
                                        );
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            FlowStatement::Repeat { body, span, .. }
            | FlowStatement::Iterate { body, span, .. } => {
                if depth + 1 > MAX_NESTING_DEPTH {
                    return sem_err(
                        src,
                        *span,
                        "Repeat/iterate nesting depth exceeds maximum limit of 64 levels",
                    );
                }
                validate_flow_body(
                    body,
                    flow_name,
                    seen_params,
                    host_map,
                    flow_map,
                    depth + 1,
                    in_sweep,
                    implicit_sweep,
                    allow_external,
                    src,
                )?;
            }
            FlowStatement::Sweep { body, span } => {
                if !matches!(
                    body.as_ref(),
                    FlowStatement::Frame(_) | FlowStatement::Invocation(_)
                ) {
                    return sem_err(
                        src,
                        *span,
                        "A 'sweep { ... }' block must contain exactly one frame statement or flow call",
                    );
                }
                validate_flow_body(
                    core::slice::from_ref(body.as_ref()),
                    flow_name,
                    seen_params,
                    host_map,
                    flow_map,
                    depth,
                    true,
                    implicit_sweep,
                    allow_external,
                    src,
                )?;
            }
        }
    }
    Ok(())
}

/// Recursively checks [`FlowStatement`] slices for DFS cycles and computes acyclic call heights in `O(V + E)`.
#[allow(
    clippy::too_many_arguments,
    reason = "threaded DFS cycle and nesting-depth state avoids heap wrapper allocation"
)]
fn detect_flow_cycles_in_body(
    flow_key: &str,
    items: &[FlowStatement],
    flow_map: &HashMap<String, &FlowDef>,
    state: &mut HashMap<String, u8>,
    heights: &mut HashMap<String, usize>,
    call_depth: usize,
    repeat_depth: usize,
    src: &str,
) -> Result<usize, CompilerError> {
    if call_depth > MAX_NESTING_DEPTH {
        let span = items.first().map_or((0, 0), |first| match first {
            FlowStatement::Frame(s) => s.span,
            FlowStatement::Invocation(i) => i.span,
            FlowStatement::Repeat { span, .. }
            | FlowStatement::Iterate { span, .. }
            | FlowStatement::Sweep { span, .. } => *span,
        });
        return sem_err(
            src,
            span,
            "Flow call depth exceeds maximum limit of 64 levels",
        );
    }
    if repeat_depth > MAX_NESTING_DEPTH {
        let span = items.first().map_or((0, 0), |first| match first {
            FlowStatement::Frame(s) => s.span,
            FlowStatement::Invocation(i) => i.span,
            FlowStatement::Repeat { span, .. }
            | FlowStatement::Iterate { span, .. }
            | FlowStatement::Sweep { span, .. } => *span,
        });
        return sem_err(
            src,
            span,
            "Nested repeat/iterate depth exceeds maximum limit of 64 levels",
        );
    }
    let mut max_child = 0usize;
    for item in items {
        match item {
            FlowStatement::Invocation(inv) => {
                let target_key = inv.name.to_ascii_lowercase();
                let child_height = match state.get(&target_key).copied().unwrap_or(0) {
                    1 => {
                        return sem_err(
                            src,
                            inv.span,
                            alloc::format!(
                                "Cyclic flow invocation detected: '{}' recursively calls '{}'",
                                flow_key,
                                inv.name
                            ),
                        );
                    }
                    0 => {
                        if let Some(target_flow) = flow_map.get(&target_key) {
                            state.insert(target_key.clone(), 1);
                            let height = detect_flow_cycles_in_body(
                                target_flow.name,
                                &target_flow.body,
                                flow_map,
                                state,
                                heights,
                                call_depth + 1,
                                repeat_depth,
                                src,
                            )?;
                            state.insert(target_key.clone(), 2);
                            heights.insert(target_key, height);
                            height
                        } else {
                            0
                        }
                    }
                    _ => heights.get(&target_key).copied().unwrap_or(0),
                };
                if 1 + child_height > MAX_NESTING_DEPTH {
                    return sem_err(
                        src,
                        inv.span,
                        "Flow call depth exceeds maximum limit of 64 levels",
                    );
                }
                max_child = max_child.max(1 + child_height);
            }
            FlowStatement::Repeat { body, .. } | FlowStatement::Iterate { body, .. } => {
                let height = detect_flow_cycles_in_body(
                    flow_key,
                    body,
                    flow_map,
                    state,
                    heights,
                    call_depth,
                    repeat_depth + 1,
                    src,
                )?;
                max_child = max_child.max(height);
            }
            FlowStatement::Sweep { body, .. } => {
                let height = detect_flow_cycles_in_body(
                    flow_key,
                    core::slice::from_ref(body.as_ref()),
                    flow_map,
                    state,
                    heights,
                    call_depth,
                    repeat_depth,
                    src,
                )?;
                max_child = max_child.max(height);
            }
            FlowStatement::Frame(_) => {}
        }
    }
    Ok(max_child)
}

/// Memoization key `(flow_lowercase_name, ordered_bound_host_names)` for `O(V + E)` DAG endpoint validation.
type InvocationMemo = HashSet<(String, alloc::vec::Vec<String>)>;

/// Validates endpoint host binding, parameter typing, and stdlib family rules across nested calls.
#[allow(
    clippy::too_many_arguments,
    reason = "threaded memoized call environment avoids wrapper allocation"
)]
fn validate_invocation_with_env(
    inv: &TemplateInvocation,
    caller_env: &HashMap<String, &HostDef>,
    caller_param_types: &HashMap<String, Option<ParamType>>,
    host_map: &HashMap<String, &HostDef>,
    flow_map: &HashMap<String, &FlowDef>,
    call_depth: usize,
    memo: &mut InvocationMemo,
    src: &str,
) -> Result<(), CompilerError> {
    if call_depth > MAX_NESTING_DEPTH {
        return sem_err(
            src,
            inv.span,
            "Flow call depth exceeds maximum limit of 64 levels",
        );
    }
    let flow_key = inv.name.to_ascii_lowercase();
    let Some(flow) = flow_map.get(&flow_key) else {
        return sem_err(
            src,
            inv.span,
            alloc::format!("Undefined flow: '{}'", inv.name),
        );
    };

    if flow.params.len() != inv.args.len() {
        return sem_err(
            src,
            inv.span,
            alloc::format!(
                "Flow '{}' expects {} arguments, got {}",
                flow.name,
                flow.params.len(),
                inv.args.len()
            ),
        );
    }

    validate_stdlib_flow_families(inv, caller_env, host_map, src)?;

    let mut param_to_host: HashMap<String, &HostDef> = HashMap::with_capacity(flow.params.len());
    let mut callee_param_types: HashMap<String, Option<ParamType>> =
        HashMap::with_capacity(flow.params.len());
    let mut bound_sig: alloc::vec::Vec<String> = alloc::vec::Vec::with_capacity(flow.params.len());
    for (i, param_name) in flow.params.iter().enumerate() {
        let declared_ty = flow.typed_params.get(i).and_then(|p| p.ty);
        callee_param_types.insert(param_name.to_ascii_lowercase(), declared_ty);
        if let Some(expected_ty) = declared_ty {
            validate_arg_type(
                &inv.args[i],
                expected_ty,
                flow.name,
                param_name,
                caller_env,
                caller_param_types,
                host_map,
                inv.span,
                src,
            )?;
        }
        if let Argument::Variable(var_name) = &inv.args[i] {
            let var_key = var_name.to_ascii_lowercase();
            if let Some(host) = caller_env
                .get(&var_key)
                .or_else(|| host_map.get(&var_key))
                .copied()
            {
                bound_sig.push(host.name.to_ascii_lowercase());
                param_to_host.insert(param_name.to_ascii_lowercase(), host);
            } else if caller_param_types.contains_key(&var_key) {
                bound_sig.push(alloc::format!("$param:{var_key}"));
            } else {
                return sem_err(
                    src,
                    inv.span,
                    alloc::format!("Undefined host: '{var_name}'"),
                );
            }
        } else {
            bound_sig.push(alloc::format!("$lit:{i}"));
        }
    }

    let memo_key = (flow_key, bound_sig);
    if memo.contains(&memo_key) {
        return Ok(());
    }

    if flow.body.is_empty() && !flow.statements.is_empty() {
        for stmt in &flow.statements {
            let caller_key = stmt.caller.node.to_ascii_lowercase();
            let callee_key = stmt.callee.node.to_ascii_lowercase();
            let caller_host = param_to_host
                .get(&caller_key)
                .or_else(|| host_map.get(&caller_key))
                .copied()
                .ok_or_else(|| CompilerError::SemanticError {
                    message: alloc::format!("Undefined host: '{}'", stmt.caller.node),
                    src: src.to_string(),
                    span: stmt.caller.span,
                })?;
            let callee_host = param_to_host
                .get(&callee_key)
                .or_else(|| host_map.get(&callee_key))
                .copied()
                .ok_or_else(|| CompilerError::SemanticError {
                    message: alloc::format!("Undefined host: '{}'", stmt.callee.node),
                    src: src.to_string(),
                    span: stmt.callee.span,
                })?;
            validate_statement_endpoints(stmt, caller_host, callee_host, src)?;
        }
        memo.insert(memo_key);
        return Ok(());
    }

    validate_flow_body_endpoints(
        &flow.body,
        &param_to_host,
        &callee_param_types,
        host_map,
        flow_map,
        call_depth,
        memo,
        src,
    )?;
    memo.insert(memo_key);
    Ok(())
}

/// Validates endpoint host compatibility recursively over [`FlowStatement`] items.
#[allow(
    clippy::too_many_arguments,
    reason = "threaded memoized validation environment avoids wrapper allocation"
)]
fn validate_flow_body_endpoints(
    items: &[FlowStatement],
    param_env: &HashMap<String, &HostDef>,
    param_types: &HashMap<String, Option<ParamType>>,
    host_map: &HashMap<String, &HostDef>,
    flow_map: &HashMap<String, &FlowDef>,
    call_depth: usize,
    memo: &mut InvocationMemo,
    src: &str,
) -> Result<(), CompilerError> {
    for item in items {
        match item {
            FlowStatement::Frame(stmt) => {
                let caller_key = stmt.caller.node.to_ascii_lowercase();
                let callee_key = stmt.callee.node.to_ascii_lowercase();
                let caller_host = param_env
                    .get(&caller_key)
                    .or_else(|| host_map.get(&caller_key))
                    .copied()
                    .ok_or_else(|| CompilerError::SemanticError {
                        message: alloc::format!("Undefined host: '{}'", stmt.caller.node),
                        src: src.to_string(),
                        span: stmt.caller.span,
                    })?;
                let callee_host = param_env
                    .get(&callee_key)
                    .or_else(|| host_map.get(&callee_key))
                    .copied()
                    .ok_or_else(|| CompilerError::SemanticError {
                        message: alloc::format!("Undefined host: '{}'", stmt.callee.node),
                        src: src.to_string(),
                        span: stmt.callee.span,
                    })?;
                validate_statement_endpoints(stmt, caller_host, callee_host, src)?;
            }
            FlowStatement::Invocation(inv) => {
                validate_invocation_with_env(
                    inv,
                    param_env,
                    param_types,
                    host_map,
                    flow_map,
                    call_depth + 1,
                    memo,
                    src,
                )?;
            }
            FlowStatement::Repeat { body, .. } | FlowStatement::Iterate { body, .. } => {
                validate_flow_body_endpoints(
                    body,
                    param_env,
                    param_types,
                    host_map,
                    flow_map,
                    call_depth,
                    memo,
                    src,
                )?;
            }
            FlowStatement::Sweep { body, .. } => {
                validate_flow_body_endpoints(
                    core::slice::from_ref(body.as_ref()),
                    param_env,
                    param_types,
                    host_map,
                    flow_map,
                    call_depth,
                    memo,
                    src,
                )?;
            }
        }
    }
    Ok(())
}

/// Checks `total` against an optional `limits.max_frames` ceiling, always rejecting arithmetic overflow.
fn check_frame_limit(
    total: u64,
    limits: CompileLimits,
    span: (usize, usize),
    src: &str,
) -> Result<(), CompilerError> {
    if let Some(max_frames) = limits.max_frames
        && total > max_frames
    {
        return sem_err(
            src,
            span,
            alloc::format!("Program exceeds maximum emitted frame limit of {max_frames} frames"),
        );
    }
    Ok(())
}

/// Computes the static frame multiplier of any range attached to a [`FrameStatement`].
fn frame_range_multiplier(stmt: &FrameStatement<'_>, src: &str) -> Result<u64, CompilerError> {
    for binding in &stmt.bindings {
        if let FieldBindingValue::Range { start, end } = &binding.value {
            return match literal_range_len(start, end) {
                Ok(Some(len)) => Ok(len),
                Ok(None) => Ok(1),
                Err(msg) => sem_err(src, binding.span, msg),
            };
        }
    }
    Ok(1)
}

/// Computes the static frame multiplier of any range attached to a [`TemplateInvocation`].
fn invocation_range_multiplier(
    inv: &TemplateInvocation<'_>,
    src: &str,
) -> Result<u64, CompilerError> {
    for arg in &inv.args {
        if let Argument::Range { start, end, span } = arg {
            return match literal_range_len(start, end) {
                Ok(Some(len)) => Ok(len),
                Ok(None) => Ok(1),
                Err(msg) => sem_err(src, *span, msg),
            };
        }
    }
    Ok(1)
}

/// Computes the exact static frame count emitted by a flow body (memoized in `O(V + E)`).
fn count_flow_emitted_frames(
    flow_key: &str,
    flow_map: &HashMap<String, &FlowDef>,
    frame_memo: &mut HashMap<String, u64>,
    limits: CompileLimits,
    src: &str,
) -> Result<u64, CompilerError> {
    if let Some(&cached) = frame_memo.get(flow_key) {
        return Ok(cached);
    }
    let Some(flow) = flow_map.get(flow_key) else {
        return Ok(0);
    };
    let count = if flow.body.is_empty() && !flow.statements.is_empty() {
        flow.statements.len() as u64
    } else {
        count_flow_items_frames(&flow.body, flow_map, frame_memo, limits, src)?
    };
    frame_memo.insert(flow_key.to_string(), count);
    Ok(count)
}

/// Computes the static frame count for a slice of [`FlowStatement`] nodes under `limits`.
fn count_flow_items_frames(
    items: &[FlowStatement],
    flow_map: &HashMap<String, &FlowDef>,
    frame_memo: &mut HashMap<String, u64>,
    limits: CompileLimits,
    src: &str,
) -> Result<u64, CompilerError> {
    let mut total = 0u64;
    for item in items {
        match item {
            FlowStatement::Frame(stmt) => {
                let mult = frame_range_multiplier(stmt, src)?;
                let Some(next) = total.checked_add(mult) else {
                    return sem_err(src, stmt.span, "Emitted frame count overflows u64");
                };
                total = next;
                check_frame_limit(total, limits, stmt.span, src)?;
            }
            FlowStatement::Invocation(inv) => {
                let sub = count_flow_emitted_frames(
                    &inv.name.to_ascii_lowercase(),
                    flow_map,
                    frame_memo,
                    limits,
                    src,
                )?;
                let mult = invocation_range_multiplier(inv, src)?;
                let Some(prod) = sub.checked_mul(mult) else {
                    return sem_err(src, inv.span, "Emitted frame count overflows u64");
                };
                let Some(next) = total.checked_add(prod) else {
                    return sem_err(src, inv.span, "Emitted frame count overflows u64");
                };
                total = next;
                check_frame_limit(total, limits, inv.span, src)?;
            }
            FlowStatement::Repeat { count, body, span }
            | FlowStatement::Iterate { count, body, span } => {
                if *count == 0 || body.is_empty() {
                    continue;
                }
                let sub = count_flow_items_frames(body, flow_map, frame_memo, limits, src)?;
                if sub == 0 {
                    continue;
                }
                let Some(prod) = count.checked_mul(sub) else {
                    return sem_err(src, *span, "Emitted frame count overflows u64");
                };
                let Some(next) = total.checked_add(prod) else {
                    return sem_err(src, *span, "Emitted frame count overflows u64");
                };
                total = next;
                check_frame_limit(total, limits, *span, src)?;
            }
            FlowStatement::Sweep { body, span } => {
                let sub = count_flow_items_frames(
                    core::slice::from_ref(body.as_ref()),
                    flow_map,
                    frame_memo,
                    limits,
                    src,
                )?;
                let Some(next) = total.checked_add(sub) else {
                    return sem_err(src, *span, "Emitted frame count overflows u64");
                };
                total = next;
                check_frame_limit(total, limits, *span, src)?;
            }
        }
    }
    Ok(total)
}

/// Computes and enforces `limits` (plus `u64` overflow checks) across `compile` [`RunStatement`] entries.
fn validate_run_frame_budget(
    items: &[RunStatement],
    flow_map: &HashMap<String, &FlowDef>,
    frame_memo: &mut HashMap<String, u64>,
    limits: CompileLimits,
    src: &str,
) -> Result<u64, CompilerError> {
    let mut total = 0u64;
    for item in items {
        match item {
            RunStatement::Frame(stmt) => {
                let mult = frame_range_multiplier(stmt, src)?;
                let Some(next) = total.checked_add(mult) else {
                    return sem_err(src, stmt.span, "Emitted frame count overflows u64");
                };
                total = next;
                check_frame_limit(total, limits, stmt.span, src)?;
            }
            RunStatement::Invocation(inv) => {
                let sub = count_flow_emitted_frames(
                    &inv.name.to_ascii_lowercase(),
                    flow_map,
                    frame_memo,
                    limits,
                    src,
                )?;
                let mult = invocation_range_multiplier(inv, src)?;
                let Some(prod) = sub.checked_mul(mult) else {
                    return sem_err(src, inv.span, "Emitted frame count overflows u64");
                };
                let Some(next) = total.checked_add(prod) else {
                    return sem_err(src, inv.span, "Emitted frame count overflows u64");
                };
                total = next;
                check_frame_limit(total, limits, inv.span, src)?;
            }
            RunStatement::Repeat { count, body, span }
            | RunStatement::Iterate { count, body, span } => {
                if *count == 0 || body.is_empty() {
                    continue;
                }
                let sub = validate_run_frame_budget(body, flow_map, frame_memo, limits, src)?;
                if sub == 0 {
                    continue;
                }
                let Some(prod) = count.checked_mul(sub) else {
                    return sem_err(src, *span, "Emitted frame count overflows u64");
                };
                let Some(next) = total.checked_add(prod) else {
                    return sem_err(src, *span, "Emitted frame count overflows u64");
                };
                total = next;
                check_frame_limit(total, limits, *span, src)?;
            }
            RunStatement::Sweep { body, span } => {
                let sub = validate_run_frame_budget(
                    core::slice::from_ref(body.as_ref()),
                    flow_map,
                    frame_memo,
                    limits,
                    src,
                )?;
                let Some(next) = total.checked_add(sub) else {
                    return sem_err(src, *span, "Emitted frame count overflows u64");
                };
                total = next;
                check_frame_limit(total, limits, *span, src)?;
            }
        }
    }
    Ok(total)
}

/// Recursively validates `compile` block [`RunStatement`] entries (`Invocation`, `Frame`, `Repeat`,
/// `Iterate`, and `Sweep`).
#[allow(
    clippy::too_many_arguments,
    reason = "threaded validation context avoids wrapper allocation"
)]
fn validate_run_statements(
    items: &[RunStatement],
    host_map: &HashMap<String, &HostDef>,
    flow_map: &HashMap<String, &FlowDef>,
    repeat_depth: usize,
    in_sweep: bool,
    implicit_sweep: bool,
    memo: &mut InvocationMemo,
    src: &str,
) -> Result<(), CompilerError> {
    let empty_env = HashMap::new();
    let empty_types = HashMap::new();
    for run_stmt in items {
        match run_stmt {
            RunStatement::Invocation(inv) => {
                validate_invocation_ranges(inv, in_sweep, implicit_sweep, src)?;
                validate_invocation_with_env(
                    inv,
                    &empty_env,
                    &empty_types,
                    host_map,
                    flow_map,
                    1,
                    memo,
                    src,
                )?;
            }
            RunStatement::Frame(stmt) => {
                validate_frame_statement(stmt, src)?;
                validate_frame_bindings(stmt, in_sweep, implicit_sweep, src)?;
                let Some(caller_host) = host_map
                    .get(&stmt.caller.node.to_ascii_lowercase())
                    .copied()
                else {
                    return sem_err(
                        src,
                        stmt.caller.span,
                        alloc::format!("Undefined host: '{}'", stmt.caller.node),
                    );
                };
                let Some(callee_host) = host_map
                    .get(&stmt.callee.node.to_ascii_lowercase())
                    .copied()
                else {
                    return sem_err(
                        src,
                        stmt.callee.span,
                        alloc::format!("Undefined host: '{}'", stmt.callee.node),
                    );
                };
                validate_statement_endpoints(stmt, caller_host, callee_host, src)?;
            }
            RunStatement::Repeat { body, span, .. } | RunStatement::Iterate { body, span, .. } => {
                if repeat_depth + 1 > MAX_NESTING_DEPTH {
                    return sem_err(
                        src,
                        *span,
                        "Repeat/iterate nesting depth exceeds maximum limit of 64 levels",
                    );
                }
                validate_run_statements(
                    body,
                    host_map,
                    flow_map,
                    repeat_depth + 1,
                    in_sweep,
                    implicit_sweep,
                    memo,
                    src,
                )?;
            }
            RunStatement::Sweep { body, span } => {
                if !matches!(
                    body.as_ref(),
                    RunStatement::Frame(_) | RunStatement::Invocation(_)
                ) {
                    return sem_err(
                        src,
                        *span,
                        "A 'sweep { ... }' block must contain exactly one frame statement or flow call",
                    );
                }
                validate_run_statements(
                    core::slice::from_ref(body.as_ref()),
                    host_map,
                    flow_map,
                    repeat_depth,
                    true,
                    implicit_sweep,
                    memo,
                    src,
                )?;
            }
        }
    }
    Ok(())
}

/// Validates file-local declarations, statement bounds, sweep rules, and `repeat` warnings on
/// modules or entry files whose cross-file `use`/`import` references have not yet been merged.
pub(crate) fn validate_module_local(
    program: &mut Program<'_>,
    src: &str,
) -> Result<(), CompilerError> {
    let allow_external = !program.config.imports.is_empty() || !program.config.uses.is_empty();
    let mut warnings = Vec::new();
    validate_core(
        program,
        src,
        CompileLimits::UNLIMITED,
        allow_external,
        true,
        &mut warnings,
    )?;
    program.warnings = warnings;
    Ok(())
}

/// Shared semantic validator supporting full entry validation and file-local library checks.
fn validate_core(
    program: &Program<'_>,
    src: &str,
    limits: CompileLimits,
    allow_external: bool,
    skip_compile_checks: bool,
    warnings: &mut Vec<CompilerWarning>,
) -> Result<(), CompilerError> {
    // 1. Check duplicate host definitions (case-insensitive)
    let mut seen_hosts: HashMap<String, (usize, usize)> = HashMap::new();
    for host in &program.hosts {
        if seen_hosts
            .insert(host.name.to_ascii_lowercase(), host.span)
            .is_some()
        {
            return sem_err(
                src,
                host.span,
                alloc::format!("Duplicate host declaration: '{}'", host.name),
            );
        }
    }
    let host_map: HashMap<String, &HostDef> = program
        .hosts
        .iter()
        .map(|h| (h.name.to_ascii_lowercase(), h))
        .collect();

    // 1b. Validate `mac <other_host>` aliases and detect cycles
    validate_mac_aliases(&program.hosts, &host_map, allow_external, src)?;

    // 2. Check duplicate flow definitions and parameters before inspecting nested calls
    let mut seen_flows: HashMap<String, (usize, usize)> = HashMap::new();
    let mut flow_params_map: HashMap<String, HashSet<String>> = HashMap::new();
    for flow in &program.flows {
        let fkey = flow.name.to_ascii_lowercase();
        if seen_flows.insert(fkey.clone(), flow.span).is_some() {
            return sem_err(
                src,
                flow.span,
                alloc::format!("Duplicate flow declaration: '{}'", flow.name),
            );
        }

        let mut seen_params: HashSet<String> = HashSet::new();
        for param in &flow.params {
            if !seen_params.insert(param.to_ascii_lowercase()) {
                return sem_err(
                    src,
                    flow.span,
                    alloc::format!("Duplicate parameter '{}' in flow '{}'", param, flow.name),
                );
            }
        }
        flow_params_map.insert(fkey, seen_params);
    }

    let flow_map: HashMap<String, &FlowDef> = program
        .flows
        .iter()
        .map(|f| (f.name.to_ascii_lowercase(), f))
        .collect();

    // 3. Validate flow bodies (frames, nested invocations, `repeat`, `iterate`, `sweep`)
    for flow in &program.flows {
        let seen_params = &flow_params_map[&flow.name.to_ascii_lowercase()];
        if flow.body.is_empty() && !flow.statements.is_empty() {
            for stmt in &flow.statements {
                validate_frame_statement(stmt, src)?;
                validate_frame_bindings(
                    stmt,
                    false,
                    program.config.implicit_sweep || flow.implicit_sweep,
                    src,
                )?;
                if !allow_external {
                    validate_flow_endpoint(
                        "caller",
                        &stmt.caller,
                        flow.name,
                        seen_params,
                        &host_map,
                        stmt.span,
                        src,
                    )?;
                    validate_flow_endpoint(
                        "callee",
                        &stmt.callee,
                        flow.name,
                        seen_params,
                        &host_map,
                        stmt.span,
                        src,
                    )?;
                }
            }
        } else {
            validate_flow_body(
                &flow.body,
                flow.name,
                seen_params,
                &host_map,
                &flow_map,
                0,
                false,
                program.config.implicit_sweep || flow.implicit_sweep,
                allow_external,
                src,
            )?;
        }
    }

    // 4. Detect cyclic `flow -> flow` calls and verify `<= 64` call depth via O(V + E) DFS
    let mut dfs_state: HashMap<String, u8> = HashMap::new();
    let mut flow_heights: HashMap<String, usize> = HashMap::new();
    for flow in &program.flows {
        let key = flow.name.to_ascii_lowercase();
        if dfs_state.get(&key).copied().unwrap_or(0) == 0 {
            dfs_state.insert(key.clone(), 1);
            let height = detect_flow_cycles_in_body(
                flow.name,
                &flow.body,
                &flow_map,
                &mut dfs_state,
                &mut flow_heights,
                0,
                0,
                src,
            )?;
            dfs_state.insert(key.clone(), 2);
            flow_heights.insert(key, height);
        }
    }

    // 4b. Collect non-fatal warnings for `repeat N { ... }` (`N > 1`) wrapping TCP/SCTP frames
    let mut tcp_sctp_memo: HashMap<String, bool> = HashMap::new();
    for flow in &program.flows {
        collect_flow_repeat_warnings(&flow.body, &flow_map, &mut tcp_sctp_memo, src, warnings);
    }

    if skip_compile_checks {
        return Ok(());
    }

    collect_run_repeat_warnings(
        &program.compile_block,
        &flow_map,
        &mut tcp_sctp_memo,
        src,
        warnings,
    );

    // 5. Check compile block invocations, inline frame statements, blocks, typing, and endpoint rules
    let mut inv_memo: InvocationMemo = HashSet::new();
    validate_run_statements(
        &program.compile_block,
        &host_map,
        &flow_map,
        0,
        false,
        program.config.implicit_sweep,
        &mut inv_memo,
        src,
    )?;

    // 6. Enforce `limits` (and arithmetic `u64` overflow checks even under `UNLIMITED`)
    let mut frame_memo: HashMap<String, u64> = HashMap::new();
    let _ = validate_run_frame_budget(
        &program.compile_block,
        &flow_map,
        &mut frame_memo,
        limits,
        src,
    )?;

    Ok(())
}

/// Performs semantic validation using explicit [`CompileLimits`], storing emitted warnings on
/// `program.warnings`.
///
/// # Errors
/// Returns a spanned [`CompilerError::SemanticError`] on validation or limit failures.
pub fn validate_semantics_with_limits(
    program: &mut Program<'_>,
    src: &str,
    limits: CompileLimits,
) -> Result<(), CompilerError> {
    let mut warnings = Vec::new();
    validate_core(program, src, limits, false, false, &mut warnings)?;
    program.warnings = warnings;
    Ok(())
}

/// Performs semantic validation on a parsed AST using [`CompileLimits::WASM`], emitting spanned
/// [`CompilerError::SemanticError`].
///
/// # Checks
/// * Mixed IPv4 and IPv6 endpoints in any statement, IP-version rules (`igmp` vs `mld`, `ndp`), and required `ip` fields for L3–L7 protocols.
/// * Out-of-range fields (`0..=255` `<u8>`, `0..=65535` `<u16>`, `vlan`/`qinq`/`innervlan` `0..=4095`, `pcp`/`exp` `0..=7`, `dei`/`bos` `0..=1`, `mpls`, `dscp`, `ecn`, `ttl`, `flowlabel`, `fragoffset` `0..=8191`, `gentrap`, `hellotime`, `syslog` `facility`/`severity`).
/// * Duplicate `host`, `flow`, or parameter declarations (case-insensitive), `mac` alias cycles, and acyclic `flow -> flow` calls.
/// * Duplicate statement modifiers, L4+L7 protocol collisions, `sweep` range limits, and typed flow argument checks.
/// * Invalid cross-protocol modifiers (`transport`, `nochecksum`, `df` on IPv6, `flowlabel` on IPv4, `badipchecksum` on IPv6, orphan VLAN/QinQ/MPLS modifiers, TCP flags/options, `nop`, SNMP version fields).
pub fn validate_semantics(program: &Program, src: &str) -> Result<(), CompilerError> {
    let mut warnings = Vec::new();
    validate_core(
        program,
        src,
        CompileLimits::WASM,
        false,
        false,
        &mut warnings,
    )
}
