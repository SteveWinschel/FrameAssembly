//! RFC 8915 Network Time Security Key Establishment (NTS-KE, TCP 4460) (`ntske`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ntske` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ntske`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "alpn",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "sni",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "rectype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "critical",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "nextproto",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "aead",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "rawrecord",
        kind: FieldKind::Flag,
    },
];

/// Parses a `ntske` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ntske_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ntske, "ntske", FIELDS, input)
}
