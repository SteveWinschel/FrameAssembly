//! HL7 FHIR R4 REST API (`fhir`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `fhir` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `fhir`.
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
        name: "resourceid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "format",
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

/// Parses a `fhir` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_fhir_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Fhir, "fhir", FIELDS, input)
}
