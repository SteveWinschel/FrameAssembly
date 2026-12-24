//! LTE eMBMS M2 Application Protocol (`m2ap`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `m2ap` and all 16 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `m2ap`.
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
        name: "schedinfo",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "m2setup",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "enbupd",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "mceupd",
        kind: FieldKind::Flag,
    },
];

/// Parses a `m2ap` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_m2ap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::M2ap, "m2ap", FIELDS, input)
}
