//! Router-port Group Management Protocol (RGMP) (`rgmp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rgmp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rgmp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hello",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "bye",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "join",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "leave",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "code",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "group",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "mcastdst",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "ttlone",
        kind: FieldKind::Bool,
    },
];

/// Parses a `rgmp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rgmp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rgmp, "rgmp", FIELDS, input)
}
