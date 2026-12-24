//! SCIM 2.0 Identity Provisioning (`scim`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `scim` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `scim`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "method",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "resource",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "scimid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "resfilter",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "hosthdr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Str,
    },
];

/// Parses a `scim` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_scim_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Scim, "scim", FIELDS, input)
}
