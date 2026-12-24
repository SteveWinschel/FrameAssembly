//! Armagetron Advanced Game Protocol (`armagetronad`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `armagetronad` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `armagetronad`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "descid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msgid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "datalen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "senderid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `armagetronad` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_armagetronad_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Armagetronad, "armagetronad", FIELDS, input)
}
