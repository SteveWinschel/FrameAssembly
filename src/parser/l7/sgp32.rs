//! GSMA SGP.32 v3.x IoT eSIM RSP (HTTP JSON ES9+/ESipa) (`sgp32`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `sgp32` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `sgp32`.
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

/// Parses a `sgp32` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_sgp32_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Sgp32, "sgp32", FIELDS, input)
}
