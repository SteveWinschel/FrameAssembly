//! Data Link SWitching (`dlsw`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dlsw` and all 15 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dlsw`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hdrlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "remotedlc",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "remotedlcpid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flowctrl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "protoid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hdrnum",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "largestframe",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sspflags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "priority",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "targetmac",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "originmac",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "originsap",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "targetsap",
        kind: FieldKind::U8,
    },
];

/// Parses a `dlsw` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dlsw_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dlsw, "dlsw", FIELDS, input)
}
