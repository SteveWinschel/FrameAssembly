//! Internet Group Membership Authentication Protocol (`igap`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `igap` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `igap`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "group",
        kind: FieldKind::Ipv4,
    },
];

/// Parses a `igap` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_igap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Igap, "igap", FIELDS, input)
}
