//! Direct Message Profile (STANAG 4406 Annex E) (`dmp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dmp` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dmp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hopcount",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "addrencoding",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "usechecksum",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "contenttype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "msgid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "subtime",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "precedence",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "secclass",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "secpolicy",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `dmp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dmp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dmp, "dmp", FIELDS, input)
}
