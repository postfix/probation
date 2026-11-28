//! Coverage of the Ruby Marshal reader (`rubygems::marshal`): the integer, float, string-encoding and
//! hash forms of a quick gemspec, the refusals of a tuple index, and the typed re-render. Every case
//! asserts the exact bytes or the exact refusal.

use probation::rubygems::marshal::{Limits, MarshalError, filter_tuple_index, validate_gemspec};

type Bytes = Vec<u8>;

fn long(n: usize) -> Bytes {
    match n {
        0 => vec![0],
        1..=122 => vec![n as u8 + 5],
        _ => vec![2, (n & 0xff) as u8, (n >> 8) as u8],
    }
}

fn sym(name: &str) -> Bytes {
    [&[b':'][..], &long(name.len()), name.as_bytes()].concat()
}

fn bin(text: &str) -> Bytes {
    [&[b'"'][..], &long(text.len()), text.as_bytes()].concat()
}

/// `I"text" E=true`.
fn utf8(text: &str) -> Bytes {
    [&[b'I'][..], &bin(text), &long(1), &sym("E"), b"T"].concat()
}

fn version(text: &str) -> Bytes {
    [
        &[b'U'][..],
        &sym("Gem::Version"),
        b"[",
        &long(1),
        &utf8(text),
    ]
    .concat()
}

fn tuple(name: &[u8], version: &[u8], platform: &[u8]) -> Bytes {
    [&b"["[..], &long(3), name, version, platform].concat()
}

fn index(tuples: &[Bytes]) -> Bytes {
    [&[4, 8, b'['][..], &long(tuples.len()), &tuples.concat()].concat()
}

fn keep_all(_: &str, _: &str, _: &str) -> bool {
    true
}

fn filter(raw: &[u8]) -> Result<Bytes, MarshalError> {
    filter_tuple_index(raw, Limits::TUPLE_INDEX, keep_all).map(|(out, _)| out)
}

fn spec(body: &[u8]) -> Result<(), MarshalError> {
    validate_gemspec(&[&[4, 8][..], body].concat(), Limits::GEMSPEC)
}

#[test]
fn errors_display_as_their_name() {
    assert_eq!(MarshalError::Truncated.to_string(), "Truncated");
    assert_eq!(
        MarshalError::DisallowedClass("X".into()).to_string(),
        "DisallowedClass(\"X\")"
    );
}

#[test]
fn index_rerenders_binary_and_named_encodings_exactly() {
    let named = [
        &b"I"[..],
        &bin("rack"),
        &long(1),
        &sym("encoding"),
        &bin("Shift_JIS"),
    ]
    .concat();
    let raw = index(&[tuple(&named, &version("1.0"), &bin("ruby"))]);
    // The independent oracle: Marshal 4.8 written out by hand (a binary string has no ivars, the named
    // encoding is the `encoding` ivar holding a String).
    let expected = [
        &[4, 8, b'['][..],
        &long(1),
        b"[",
        &long(3),
        b"I",
        &bin("rack"),
        &long(1),
        &sym("encoding"),
        &bin("Shift_JIS"),
        b"U",
        &sym("Gem::Version"),
        b"[",
        &long(1),
        &utf8("1.0"),
        &bin("ruby"),
    ]
    .concat();
    assert_eq!(filter(&raw).unwrap(), expected);
}

#[test]
fn index_refuses_shapes_outside_the_tuple_contract() {
    let ok_version = version("1.0");
    let pad = [b'0'; 8];
    let cases: Vec<(&str, Bytes, MarshalError)> = vec![
        (
            "a four-slot array",
            index(&[[&b"["[..], &long(4), &pad].concat()]),
            MarshalError::Shape("a container too long for an index tuple"),
        ),
        (
            "a four-pair hash",
            index(&[[&b"{"[..], &long(4), &pad].concat()]),
            MarshalError::Shape("a container too long for an index tuple"),
        ),
        (
            "Gem::Requirement in a tuple",
            index(&[tuple(
                &bin("a"),
                &[&b"U"[..], &sym("Gem::Requirement"), b"0"].concat(),
                &bin("ruby"),
            )]),
            MarshalError::DisallowedClass("Gem::Requirement".into()),
        ),
        (
            "Time through U",
            index(&[tuple(
                &bin("a"),
                &[&b"U"[..], &sym("Time"), b"0"].concat(),
                &bin("ruby"),
            )]),
            MarshalError::WrongPayloadKind("Time".into()),
        ),
        (
            "a Gem::Version payload that is not [String]",
            index(&[tuple(
                &bin("a"),
                &[
                    &b"U"[..],
                    &sym("Gem::Version"),
                    b"[",
                    &long(1),
                    b"i",
                    &long(7),
                ]
                .concat(),
                &bin("ruby"),
            )]),
            MarshalError::Shape("Gem::Version payload is not [String]"),
        ),
        (
            "a class name that is no symbol",
            index(&[tuple(
                &bin("a"),
                &[&b"U"[..], b"i", &long(1)].concat(),
                &bin("ruby"),
            )]),
            MarshalError::UnknownTypeTag(b'i'),
        ),
        (
            "an I wrapper around an integer",
            index(&[tuple(
                &[&b"I"[..], b"i", &long(1)].concat(),
                &ok_version,
                &bin("ruby"),
            )]),
            MarshalError::UnknownTypeTag(b'i'),
        ),
        (
            "an E ivar that is no boolean",
            index(&[tuple(
                &[&b"I"[..], &bin("a"), &long(1), &sym("E"), b"i"].concat(),
                &ok_version,
                &bin("ruby"),
            )]),
            MarshalError::UnknownTypeTag(b'i'),
        ),
        (
            "an encoding ivar that is no string",
            index(&[tuple(
                &[&b"I"[..], &bin("a"), &long(1), &sym("encoding"), b"T"].concat(),
                &ok_version,
                &bin("ruby"),
            )]),
            MarshalError::Shape("encoding ivar is not a string"),
        ),
        (
            "a string ivar other than the encoding",
            index(&[tuple(
                &[&b"I"[..], &bin("a"), &long(1), &sym("@x"), b"T"].concat(),
                &ok_version,
                &bin("ruby"),
            )]),
            MarshalError::Shape("string ivar other than the encoding"),
        ),
        (
            "a user-defined payload in a tuple index",
            index(&[tuple(
                &bin("a"),
                &[&b"u"[..], &sym("Time"), &long(0)].concat(),
                &bin("ruby"),
            )]),
            MarshalError::DisallowedClass("Time".into()),
        ),
        (
            "a hash in a tuple slot",
            index(&[tuple(
                &bin("a"),
                &version("1.0"),
                &[&b"{"[..], &long(1), &sym("k"), b"T"].concat(),
            )]),
            MarshalError::Shape("an index entry is not [name, Gem::Version, platform]"),
        ),
        (
            "a float in a tuple index",
            index(&[tuple(
                &bin("a"),
                &[&b"f"[..], &long(1), b"1"].concat(),
                &bin("ruby"),
            )]),
            MarshalError::UnknownTypeTag(b'f'),
        ),
    ];
    for (what, raw, expected) in cases {
        assert_eq!(filter(&raw).unwrap_err(), expected, "{what}");
    }
}

#[test]
fn gemspec_accepts_integers_floats_bignums_hashes_and_plain_strings() {
    let cases: Vec<(&str, Bytes)> = vec![
        (
            "a negative multi-byte integer",
            [&b"i"[..], &[0xff, 0x7f]].concat(),
        ),
        (
            "a positive multi-byte integer",
            [&b"i"[..], &[2, 0, 1]].concat(),
        ),
        (
            "a positive bignum",
            [&b"l+"[..], &long(1), &[1, 0]].concat(),
        ),
        (
            "a negative bignum",
            [&b"l-"[..], &long(2), &[1, 0, 2, 0]].concat(),
        ),
        ("a float", [&b"f"[..], &long(3), b"1.5"].concat()),
        ("a plain binary string", bin("text")),
        (
            "a string with an encoding ivar",
            [
                &b"I"[..],
                &bin("a"),
                &long(1),
                &sym("encoding"),
                &bin("UTF-8"),
            ]
            .concat(),
        ),
        (
            "a hash of more than three pairs",
            // The first key defines the symbol, the others link to it.
            [
                &b"{"[..],
                &long(4),
                &sym("k"),
                b"T",
                &[b';', 0, b'T'].repeat(3),
            ]
            .concat(),
        ),
        (
            "an array of more than three items",
            [&b"["[..], &long(5), b"00000"].concat(),
        ),
        (
            "Time with ivars",
            [
                &b"Iu"[..],
                &sym("Time"),
                &long(8),
                &[0; 8],
                &long(1),
                &sym("zone"),
                b"0",
            ]
            .concat(),
        ),
        (
            "a Gem::Requirement object",
            [
                &b"o"[..],
                &sym("Gem::Requirement"),
                &long(1),
                &sym("@requirements"),
                b"0",
            ]
            .concat(),
        ),
        (
            "a nested stream",
            [
                &b"u"[..],
                &sym("Gem::Specification"),
                &long(3),
                &[4, 8, b'0'],
            ]
            .concat(),
        ),
    ];
    for (what, body) in cases {
        assert_eq!(spec(&body), Ok(()), "{what}");
    }
}

#[test]
fn gemspec_refuses_what_the_contract_does_not_cover() {
    let cases: Vec<(&str, Bytes, MarshalError)> = vec![
        (
            "a bignum with a bad sign",
            [&b"l?"[..], &long(1), &[1, 0]].concat(),
            MarshalError::BadInteger,
        ),
        (
            "a bignum wider than 64 bits",
            [&b"l+"[..], &long(5), &[0; 10]].concat(),
            MarshalError::BadInteger,
        ),
        (
            "a link to a negative index",
            [&b"@"[..], &[0xff, 0x7f]].concat(),
            MarshalError::BadLink,
        ),
        (
            "Gem::Specification as a user-marshal object",
            [&b"U"[..], &sym("Gem::Specification"), b"0"].concat(),
            MarshalError::WrongPayloadKind("Gem::Specification".into()),
        ),
        (
            "Gem::Specification as an inline object",
            [&b"o"[..], &sym("Gem::Specification"), &long(0)].concat(),
            MarshalError::WrongPayloadKind("Gem::Specification".into()),
        ),
        (
            "an unlisted class as an inline object",
            [&b"o"[..], &sym("Evil"), &long(0)].concat(),
            MarshalError::DisallowedClass("Evil".into()),
        ),
        (
            "a Gem::Version payload kind of u",
            [&b"u"[..], &sym("Gem::Version"), &long(0)].concat(),
            MarshalError::WrongPayloadKind("Gem::Version".into()),
        ),
        (
            "a Time payload of seven bytes",
            [&b"u"[..], &sym("Time"), &long(7), &[0; 7]].concat(),
            MarshalError::WrongPayloadKind("Time".into()),
        ),
        (
            "a nested payload that is no stream",
            [&b"u"[..], &sym("Gem::Specification"), &long(1), b"x"].concat(),
            MarshalError::NotAStream,
        ),
        (
            "bytes after the value",
            [&b"0"[..], b"x"].concat(),
            MarshalError::TrailingData,
        ),
        (
            "a nested stream with bytes after its value",
            [
                &b"u"[..],
                &sym("Gem::Specification"),
                &long(4),
                &[4, 8, b'0', b'0'],
            ]
            .concat(),
            MarshalError::TrailingData,
        ),
    ];
    for (what, body, expected) in cases {
        assert_eq!(spec(&body).unwrap_err(), expected, "{what}");
    }
}
