//! TP-Link Kasa Smart Home Protocol (`tplinksmarthome`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `tplinksmarthome` and all 15 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `tplinksmarthome`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "getsysinfo",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "relaystate",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "setrelay",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "ledoff",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "alias",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "deviceid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "model",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "swver",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "hwver",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "rssi",
        kind: FieldKind::I32,
    },
    FieldSpec {
        name: "emeter",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "powermw",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "voltagemv",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "currentma",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "rawjson",
        kind: FieldKind::Str,
    },
];

/// Parses a `tplinksmarthome` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_tplinksmarthome_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Tplinksmarthome, "tplinksmarthome", FIELDS, input)
}
