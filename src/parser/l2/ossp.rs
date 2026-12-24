//! IEEE 802.3 Organization Specific Slow Protocol (OSSP) (`ossp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ossp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ossp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "subtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "oui",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "ossubtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "padlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "esmcflag",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "ql",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "eventflag",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tlvdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `ossp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ossp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ossp, "ossp", FIELDS, input)
}
