//! Intel ANS NIC Teaming Probe (`intelans`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `intelans` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `intelans`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "appid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "revid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "senderid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "teamid",
        kind: FieldKind::U32,
    },
];

/// Parses a `intelans` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_intelans_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Intelans, "intelans", FIELDS, input)
}
