//! PPP Compressed Datagram (`pppcomp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `pppcomp` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `pppcomp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "compbytes",
        kind: FieldKind::Hex,
    },
];

/// Parses a `pppcomp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_pppcomp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Pppcomp, "pppcomp", FIELDS, input)
}
