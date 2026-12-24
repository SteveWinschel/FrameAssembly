//! 3Com Network Jack (NJ200) (`njack`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `njack` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `njack`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "magic",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tlvtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tlvlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tlvdata",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "devname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "portidx",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "vlanid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
];

/// Parses a `njack` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_njack_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Njack, "njack", FIELDS, input)
}
