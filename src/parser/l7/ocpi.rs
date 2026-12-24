//! Open Charge Point Interface (OCPI 2.2.1) (`ocpi`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ocpi` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ocpi`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "method",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "ocpiversion",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "module",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "country",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "partyid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "reqid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "token",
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

/// Parses a `ocpi` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ocpi_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ocpi, "ocpi", FIELDS, input)
}
