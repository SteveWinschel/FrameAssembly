//! Media Resource Control Protocol v2 (`mrcpv2`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mrcpv2` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mrcpv2`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "stop",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "speak",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "recognize",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "definegrammar",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "getparams",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "setparams",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "bargein",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "method",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "reqid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "channelid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "contenttype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U16,
    },
];

/// Parses a `mrcpv2` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mrcpv2_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mrcpv2, "mrcpv2", FIELDS, input)
}
