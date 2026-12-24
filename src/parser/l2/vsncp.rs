//! PPP Vendor-Specific Network Control Protocol (`vsncp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `vsncp` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `vsncp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "code",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ident",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pdntype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "optdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `vsncp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_vsncp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Vsncp, "vsncp", FIELDS, input)
}
