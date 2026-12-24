//! Aruba Real-Time Location System (RTLS) (`rtls`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rtls` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rtls`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msgid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "vermaj",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "vermin",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "datalen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "apmac",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "signature",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `rtls` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rtls_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rtls, "rtls", FIELDS, input)
}
