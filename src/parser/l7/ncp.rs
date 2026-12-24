//! NetWare Core Protocol (NCP over TCP) (`ncp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ncp` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ncp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "magic",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "ncpver",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "replybuf",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "ncptype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ncpseq",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "connlo",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "task",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "connhi",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "func",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "subfunc",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "bodyhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `ncp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ncp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ncp, "ncp", FIELDS, input)
}
