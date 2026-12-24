//! HP Extended LLC (SAP 0xF8) (`hpextllc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `hpextllc` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `hpextllc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "dxsap",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "sxsap",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "hpdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `hpextllc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_hpextllc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Hpextllc, "hpextllc", FIELDS, input)
}
