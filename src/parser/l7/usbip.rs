//! Linux USB/IP Protocol (`usbip`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `usbip` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `usbip`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "operation",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "busid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `usbip` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_usbip_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Usbip, "usbip", FIELDS, input)
}
