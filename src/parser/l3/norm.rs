//! NACK-Oriented Reliable Multicast (NORM) (`norm`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `norm` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `norm`.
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
        name: "hlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sequence",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "sourceid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "instanceid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "grtt",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "backoff",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "gsize",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "objtid",
        kind: FieldKind::U16,
    },
];

/// Parses a `norm` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_norm_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Norm, "norm", FIELDS, input)
}
