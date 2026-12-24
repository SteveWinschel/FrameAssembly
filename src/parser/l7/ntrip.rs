//! NTRIP v1/v2 GNSS Corrections (`ntrip`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ntrip` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ntrip`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "method",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "mountpoint",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "ntripver",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "useragent",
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
        kind: FieldKind::Hex,
    },
];

/// Parses a `ntrip` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ntrip_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ntrip, "ntrip", FIELDS, input)
}
