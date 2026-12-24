//! Data Validation & Certification Server (DVCS) (`dvcs`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dvcs` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dvcs`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "method",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "uri",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "hosthdr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "reqder",
        kind: FieldKind::Hex,
    },
];

/// Parses a `dvcs` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dvcs_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dvcs, "dvcs", FIELDS, input)
}
