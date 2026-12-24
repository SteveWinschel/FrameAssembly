//! GSMA SGP.22 v2.x Consumer eSIM RSP (HTTP JSON ES9+) (`sgp22`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `sgp22` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `sgp22`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "endpoint",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "smdp",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "adminproto",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "challenge",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "euiccinfo1",
        kind: FieldKind::Str,
    },
];

/// Parses a `sgp22` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_sgp22_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Sgp22, "sgp22", FIELDS, input)
}
