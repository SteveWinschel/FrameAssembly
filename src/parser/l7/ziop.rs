//! CORBA Zipped Inter-ORB Protocol (ZIOP) (`ziop`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ziop` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ziop`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "magic",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "giopmaj",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "giopmin",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgsize",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "compid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "origlen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `ziop` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ziop_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ziop, "ziop", FIELDS, input)
}
