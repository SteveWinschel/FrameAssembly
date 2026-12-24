//! Emerson Control Techniques ECMP (`ecmp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ecmp` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ecmp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "dstscheme",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "srcscheme",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "txid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "chunks",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "maxresp",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "command",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "isresponse",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "option",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "attrcount",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "menu",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "param",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "slot",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "linknum",
        kind: FieldKind::U8,
    },
];

/// Parses a `ecmp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ecmp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ecmp, "ecmp", FIELDS, input)
}
