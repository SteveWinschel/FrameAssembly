//! ETSI DVB-IPDC ESG Bootstrap (`dvbipdc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dvbipdc` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dvbipdc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "alcver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cflag",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sflag",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "oflag",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hflag",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "tflag",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "aflag",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "bflag",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "hdrlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "codepoint",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `dvbipdc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dvbipdc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dvbipdc, "dvbipdc", FIELDS, input)
}
