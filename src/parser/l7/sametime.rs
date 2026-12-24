//! Lotus / HCL Sametime Protocol (`sametime`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `sametime` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `sametime`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "stlen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "sttype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "stoptions",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "channelid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "majorver",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "minorver",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "srvapp",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "serviceid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "logintype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "userid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "password",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "bodyhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `sametime` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_sametime_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Sametime, "sametime", FIELDS, input)
}
