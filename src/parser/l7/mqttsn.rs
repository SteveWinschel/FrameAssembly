//! MQTT for Sensor Networks (MQTT-SN) (`mqttsn`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mqttsn` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mqttsn`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "gwid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "duration",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "protoid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "topicid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msgid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "clientid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "topic",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "returncode",
        kind: FieldKind::U8,
    },
];

/// Parses a `mqttsn` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mqttsn_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mqttsn, "mqttsn", FIELDS, input)
}
