//! CORBA GIOP (`giop`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `giop` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `giop`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "majorver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "minorver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "littleendian",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "fragment",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "ziop",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reqid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "operation",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "objkey",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "replystatus",
        kind: FieldKind::U32,
    },
];

/// Parses a `giop` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_giop_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Giop, "giop", FIELDS, input)
}
