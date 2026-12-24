//! ITU-T H.223 Multiplex (`h223`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `h223` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `h223`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "syncflag",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "mc",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mpl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "vc",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "al2seq",
        kind: FieldKind::U8,
    },
];

/// Parses a `h223` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_h223_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::H223, "h223", FIELDS, input)
}
