//! PPP Bridging Control Protocol Bridged PDU (`bcpbpdu`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `bcpbpdu` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `bcpbpdu`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "bcpflags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mactype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "innerhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `bcpbpdu` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_bcpbpdu_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Bcpbpdu, "bcpbpdu", FIELDS, input)
}
