//! Parrot AR.Drone AT Control Protocol (`ardrone`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ardrone` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ardrone`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "command",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "arg",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "roll",
        kind: FieldKind::I32,
    },
    FieldSpec {
        name: "pitch",
        kind: FieldKind::I32,
    },
    FieldSpec {
        name: "gaz",
        kind: FieldKind::I32,
    },
    FieldSpec {
        name: "yaw",
        kind: FieldKind::I32,
    },
];

/// Parses a `ardrone` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ardrone_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ardrone, "ardrone", FIELDS, input)
}
