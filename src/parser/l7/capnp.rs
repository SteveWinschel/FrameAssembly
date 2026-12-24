//! Cap'n Proto Stream Framing (`capnp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `capnp` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `capnp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "segcount",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "seg0words",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `capnp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_capnp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Capnp, "capnp", FIELDS, input)
}
