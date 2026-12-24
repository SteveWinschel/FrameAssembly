//! 29West LBM Topic Resolution (`lbmr`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `lbmr` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `lbmr`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "opts",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "tqrs",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tirs",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "qqrs",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "qirs",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "topic",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "txport",
        kind: FieldKind::U16,
    },
];

/// Parses a `lbmr` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_lbmr_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Lbmr, "lbmr", FIELDS, input)
}
