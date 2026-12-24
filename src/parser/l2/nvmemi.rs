//! NVM Express Management Interface (NVMe-MI 1.2/2.0) over MCTP (`msgtype = 0x04`) (`nvmemi`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `nvmemi` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `nvmemi`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "dsteid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "srceid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ror",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "nmimt",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "csi",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dword0",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "dword1",
        kind: FieldKind::U32,
    },
];

/// Parses a `nvmemi` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_nvmemi_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Nvmemi, "nvmemi", FIELDS, input)
}
