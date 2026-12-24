//! Roughtime Cryptographic Time Synchronization (`roughtime`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `roughtime` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `roughtime`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ietf",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "legacy",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "nonce",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "padlen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "verlist",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "srvhash",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "numtags",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "midpoint",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "radius",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "roothex",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "sighex",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "certhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `roughtime` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_roughtime_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Roughtime, "roughtime", FIELDS, input)
}
