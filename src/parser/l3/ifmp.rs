//! Ipsilon Flow Management Protocol (IFMP) (`ifmp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ifmp` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ifmp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "optype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reserved",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msglen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "flowid",
        kind: FieldKind::U32,
    },
];

/// Parses a `ifmp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ifmp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ifmp, "ifmp", FIELDS, input)
}
