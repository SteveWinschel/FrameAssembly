//! IEN 116 Host Name Server (`nameserver`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `nameserver` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `nameserver`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "bytecount",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "entrytype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "hostname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "hostaddr",
        kind: FieldKind::Ipv4,
    },
];

/// Parses a `nameserver` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_nameserver_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Nameserver, "nameserver", FIELDS, input)
}
