//! BSD Comsat / Biff Notification (`comsat`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `comsat` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `comsat`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "user",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "offset",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "mailbox",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "raw",
        kind: FieldKind::Str,
    },
];

/// Parses a `comsat` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_comsat_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Comsat, "comsat", FIELDS, input)
}
