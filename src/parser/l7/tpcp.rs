//! Alteon Transparent Proxy Cache Protocol (TPCP) (`tpcp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `tpcp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `tpcp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "tpcpver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tpcptype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ident",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "cliport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "cliip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "srvip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "srvport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "vport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "bodyhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `tpcp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_tpcp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Tpcp, "tpcp", FIELDS, input)
}
