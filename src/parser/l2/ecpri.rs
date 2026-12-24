//! evolved Common Public Radio Interface (`ecpri`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ecpri` and all 15 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ecpri`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "owdelay",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "remotereset",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "eventind",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "iqdata",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "bitseq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "rtctrl",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "genxfer",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "rmemaccess",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "revision",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "concat",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "measid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "actiontype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "compvalue",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "resetid",
        kind: FieldKind::U16,
    },
];

/// Parses a `ecpri` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ecpri_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ecpri, "ecpri", FIELDS, input)
}
