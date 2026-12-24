//! DTN Asynchronous Management Protocol (`amp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `amp` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `amp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgheader",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cborbody",
        kind: FieldKind::Hex,
    },
];

/// Parses a `amp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_amp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Amp, "amp", FIELDS, input)
}
