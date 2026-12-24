//! EMI/UCP SMSC Protocol (`ucp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ucp` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ucp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "trn",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "optype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "ot",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "adc",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "oadc",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "pid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "msg",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "resack",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "nack",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "errcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "username",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "password",
        kind: FieldKind::Str,
    },
];

/// Parses a `ucp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ucp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ucp, "ucp", FIELDS, input)
}
