//! ICQ Classic UDP Protocol (`icq`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `icq` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `icq`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "icqver",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "icqzero",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "uin",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "icqcmd",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "icqseq1",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "icqseq2",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "checkcode",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "clientport",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "password",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "msgtext",
        kind: FieldKind::Str,
    },
];

/// Parses a `icq` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_icq_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Icq, "icq", FIELDS, input)
}
