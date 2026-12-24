//! JSON Meta Application Protocol (JMAP) (`jmap`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `jmap` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `jmap`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "method",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "uri",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "hosthdr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "using",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "callname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "callid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Str,
    },
];

/// Parses a `jmap` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_jmap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Jmap, "jmap", FIELDS, input)
}
