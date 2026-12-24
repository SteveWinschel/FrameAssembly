//! Cisco Interior Gateway Routing Protocol (IGRP) (`igrp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `igrp` and all 14 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `igrp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "update",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "request",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "edition",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "asn",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "interior",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "system",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "exterior",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "routeip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "delay",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "bandwidth",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "reliability",
        kind: FieldKind::U8,
    },
];

/// Parses a `igrp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_igrp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Igrp, "igrp", FIELDS, input)
}
