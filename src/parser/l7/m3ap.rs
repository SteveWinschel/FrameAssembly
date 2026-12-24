//! LTE eMBMS M3 Application Protocol (`m3ap`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `m3ap` and all 16 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `m3ap`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "initiating",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "success",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "unsuccess",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "proccode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "criticality",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "reset",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "errorind",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "setup",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "setupresp",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "iebytes",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "sessionstart",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "sessionstop",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "sessionupdate",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "m3setup",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "mceupd",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "tmgi",
        kind: FieldKind::Hex,
    },
];

/// Parses a `m3ap` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_m3ap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::M3ap, "m3ap", FIELDS, input)
}
