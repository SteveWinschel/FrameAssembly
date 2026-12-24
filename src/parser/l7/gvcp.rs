//! GigE Vision Control Protocol (GVCP) (`gvcp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `gvcp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `gvcp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "key",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cmd",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "reqid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "isack",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "regaddr",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "regval",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "memcount",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `gvcp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_gvcp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Gvcp, "gvcp", FIELDS, input)
}
