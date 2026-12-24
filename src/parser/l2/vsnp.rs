//! PPP Vendor-Specific Network Protocol (`vsnp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `vsnp` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `vsnp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "pdnid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "vsnpdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `vsnp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_vsnp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Vsnp, "vsnp", FIELDS, input)
}
