//! MikroTik MAC-Telnet (`mactelnet`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mactelnet` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mactelnet`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pkttype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "start",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "ackpkt",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "endpkt",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "srcmacval",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "dstmacval",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "clienttype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "counter",
        kind: FieldKind::U32,
    },
];

/// Parses a `mactelnet` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mactelnet_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mactelnet, "mactelnet", FIELDS, input)
}
