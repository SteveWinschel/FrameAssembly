//! Cisco Wireless LAN Context Control Protocol (WLCCP) (`wlccp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `wlccp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `wlccp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "length",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "srcaddr",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "dstaddr",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "hopcount",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "priority",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "age",
        kind: FieldKind::U16,
    },
];

/// Parses a `wlccp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_wlccp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Wlccp, "wlccp", FIELDS, input)
}
