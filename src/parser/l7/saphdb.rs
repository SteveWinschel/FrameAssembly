//! SAP HANA SQL Command Network Protocol (`saphdb`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `saphdb` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `saphdb`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "packetcount",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "varpartlen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "varpartsize",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "numsegm",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "packetopts",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "segmlen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "segmofs",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "numparts",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "segmnum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "segmkind",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "commit",
        kind: FieldKind::U8,
    },
];

/// Parses a `saphdb` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_saphdb_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Saphdb, "saphdb", FIELDS, input)
}
