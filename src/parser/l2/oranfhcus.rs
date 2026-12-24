//! O-RAN Fronthaul CUS-Plane (eCPRI) (`oranfhcus`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `oranfhcus` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `oranfhcus`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "eaxc",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "frameid",
        kind: FieldKind::U8,
    },
];

/// Parses a `oranfhcus` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_oranfhcus_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Oranfhcus, "oranfhcus", FIELDS, input)
}
