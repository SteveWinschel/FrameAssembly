//! X.509 Certificate Revocation List (HTTP CRL) (`crl`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `crl` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `crl`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "method",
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
        name: "status",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "crlder",
        kind: FieldKind::Hex,
    },
];

/// Parses a `crl` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_crl_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Crl, "crl", FIELDS, input)
}
