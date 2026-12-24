//! MPLS CESoPSN Pseudowire over UDP (RFC 5086) (`pwcesopsn`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `pwcesopsn` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `pwcesopsn`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "bits03",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "lm",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rbit",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "frag",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "length",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `pwcesopsn` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_pwcesopsn_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Pwcesopsn, "pwcesopsn", FIELDS, input)
}
