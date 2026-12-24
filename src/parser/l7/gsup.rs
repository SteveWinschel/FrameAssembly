//! Osmocom GSUP (`gsup`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `gsup` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `gsup`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "imsi",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "cause",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cndomain",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "sessionstate",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgclass",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sourcename",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "destname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "rat",
        kind: FieldKind::U8,
    },
];

/// Parses a `gsup` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_gsup_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Gsup, "gsup", FIELDS, input)
}
