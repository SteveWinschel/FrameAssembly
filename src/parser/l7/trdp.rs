//! Train Realtime Data Protocol (`trdp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `trdp` and all 15 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `trdp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "comid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "etbtopo",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "opertopo",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "replycomid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "replyip",
        kind: FieldKind::Ipv4,
    },
    FieldSpec {
        name: "replystatus",
        kind: FieldKind::I32,
    },
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "replytimeout",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "srcuri",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "dsturi",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "dataset",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "badheaderfcs",
        kind: FieldKind::Bool,
    },
];

/// Parses a `trdp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_trdp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Trdp, "trdp", FIELDS, input)
}
