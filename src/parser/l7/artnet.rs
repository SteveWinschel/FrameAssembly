//! Art-Net (DMX512 over UDP) (`artnet`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `artnet` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `artnet`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "opcode",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "physical",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "universe",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "subnet",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "net",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dmx",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "channels",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "shortname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "longname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "talktome",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "priority",
        kind: FieldKind::U8,
    },
];

/// Parses a `artnet` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_artnet_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Artnet, "artnet", FIELDS, input)
}
