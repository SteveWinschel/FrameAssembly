//! Nortel / Avaya Discovery Protocol (SONMP) (`sonmp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `sonmp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `sonmp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ipaddr",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "segmentid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "chassis",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "backplane",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "state",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "numlinks",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "slot",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "port",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "local",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "global",
        kind: FieldKind::Bool,
    },
];

/// Parses a `sonmp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_sonmp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Sonmp, "sonmp", FIELDS, input)
}
