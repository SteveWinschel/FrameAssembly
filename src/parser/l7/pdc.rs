//! PDC (Private Data Channel / IEEE C37.118 Predecessor) (`pdc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `pdc` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `pdc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "li",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "mpducode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cdt",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "state",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `pdc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_pdc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Pdc, "pdc", FIELDS, input)
}
