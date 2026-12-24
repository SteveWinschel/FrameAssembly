//! SOAP 1.2 Envelope over HTTP (`soap`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `soap` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `soap`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "soapver",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "action",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "uri",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "hosthdr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "bodyelem",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "faultcode",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U16,
    },
];

/// Parses a `soap` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_soap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Soap, "soap", FIELDS, input)
}
