//! High-Speed LAN Instrument Protocol (HiSLIP) (`hislip`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `hislip` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `hislip`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "ctrlcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "clientver",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "vendorid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "param",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "subaddr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "hexdata",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "prologue",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "msgid",
        kind: FieldKind::U32,
    },
];

/// Parses a `hislip` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_hislip_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Hislip, "hislip", FIELDS, input)
}
