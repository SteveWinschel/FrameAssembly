//! ONC-RPC NIS Password Daemon (yppasswdd) (`yppasswd`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `yppasswd` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `yppasswd`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "xid",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "rpcvers",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "prog",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "vers",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "proc",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "credflavor",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "argshex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `yppasswd` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_yppasswd_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Yppasswd, "yppasswd", FIELDS, input)
}
