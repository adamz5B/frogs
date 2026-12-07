//! The one lexical scan every driver's `translate_named_params` is built on: a `:name` is a placeholder only where the
//! database would read it as code. Literals, quoted identifiers and comments pass through byte for byte.
//!
//! This is not a SQL parser. It only knows enough to tell code from not-code, and anything it doesn't recognise is
//! treated as code. An unterminated literal or comment runs to the end of the script; the database reports the real
//! syntax error.
//!
//! Known limit: Postgres array slicing between two column names, `arr[lo:hi]`, still reads `:hi` as a placeholder.

use std::iter::Peekable;
use std::str::CharIndices;

use super::ascii_param_name_at;

/// How one database tells code apart from literals and comments.
#[derive(Debug)]
pub struct Dialect {
    /// `::` is skipped whole. Off for MSSQL only, which has no such cast operator.
    double_colon_is_cast: bool,
    /// `\'` and `\"` don't close a string.
    backslash_escapes: bool,
    backtick_identifiers: bool,
    bracket_identifiers: bool,
    dollar_quoting: bool,
    hash_line_comments: bool,
    /// `--` starts a comment only when whitespace, a control character or the end follows: `a--b` is `a - (-b)`.
    dash_comment_needs_space: bool,
    /// `/*! ... */` is run by the server, so its contents are code.
    executable_comments: bool,
    nested_block_comments: bool,
    /// `E'it\'s'`.
    e_strings: bool,
    /// `q'[it's]'`.
    q_quotes: bool,
}

impl Dialect {
    /// Standard SQL strings, quoted identifiers and comments, nothing more.
    pub(crate) const STANDARD: Dialect = Dialect {
        double_colon_is_cast: true,
        backslash_escapes: false,
        backtick_identifiers: false,
        bracket_identifiers: false,
        dollar_quoting: false,
        hash_line_comments: false,
        dash_comment_needs_space: false,
        executable_comments: false,
        nested_block_comments: false,
        e_strings: false,
        q_quotes: false,
    };
    pub(crate) const POSTGRES: Dialect = Dialect {
        dollar_quoting: true,
        nested_block_comments: true,
        e_strings: true,
        ..Self::STANDARD
    };
    pub(crate) const SQLITE: Dialect = Dialect {
        backtick_identifiers: true,
        bracket_identifiers: true,
        ..Self::STANDARD
    };
    pub(crate) const MYSQL: Dialect = Dialect {
        backslash_escapes: true,
        backtick_identifiers: true,
        hash_line_comments: true,
        dash_comment_needs_space: true,
        executable_comments: true,
        ..Self::STANDARD
    };
    pub(crate) const MSSQL: Dialect = Dialect {
        double_colon_is_cast: false,
        bracket_identifiers: true,
        nested_block_comments: true,
        ..Self::STANDARD
    };
    pub(crate) const ORACLE: Dialect = Dialect {
        q_quotes: true,
        ..Self::STANDARD
    };

    /// By `connections.json` driver name, whether or not that driver is compiled in.
    pub(crate) fn for_driver(driver: &str) -> &'static Dialect {
        match driver {
            "postgres" => &Self::POSTGRES,
            "sqlite" => &Self::SQLITE,
            "mysql" => &Self::MYSQL,
            "mssql" => &Self::MSSQL,
            "oracle" => &Self::ORACLE,
            _ => &Self::STANDARD,
        }
    }
}

#[derive(Debug, PartialEq)]
pub(crate) enum Piece<'a> {
    /// Copied to the output unchanged.
    Verbatim(&'a str),
    /// A `:name` in code position, without its colon.
    Param(&'a str),
}

type Chars<'a> = Peekable<CharIndices<'a>>;

/// Splits `script` into placeholders and the text between them. The only way forward through the script is
/// `chars.next()`, so no index arithmetic can stall the loop or land mid-character.
pub(crate) fn scan<'a>(script: &'a str, dialect: &Dialect) -> Vec<Piece<'a>> {
    let mut pieces = Vec::new();
    let mut copied = 0;
    let mut chars = script.char_indices().peekable();

    while let Some((i, c)) = chars.next() {
        match c {
            '\'' | '"' => skip_quoted(&mut chars, c, dialect.backslash_escapes),
            '`' if dialect.backtick_identifiers => skip_quoted(&mut chars, '`', false),
            '[' if dialect.bracket_identifiers => skip_quoted(&mut chars, ']', false),
            '-' if next_is(&mut chars, '-') => {
                let after = script[i..].chars().nth(2);
                if !dialect.dash_comment_needs_space || after.is_none_or(|a| a.is_whitespace() || a.is_control()) {
                    skip_line(&mut chars);
                }
            }
            '#' if dialect.hash_line_comments => skip_line(&mut chars),
            '/' if next_is(&mut chars, '*') => {
                if !(dialect.executable_comments && script[i..].starts_with("/*!")) {
                    chars.next();
                    skip_block_comment(&mut chars, dialect.nested_block_comments);
                }
            }
            '$' if dialect.dollar_quoting => {
                if let Some(delimiter) = dollar_delimiter(&script[i..]) {
                    let body = i + delimiter.len();
                    let end = script[body..].find(delimiter).map_or(script.len(), |at| body + at + delimiter.len());
                    advance_to(&mut chars, end);
                }
            }
            ':' => {
                if dialect.double_colon_is_cast && next_is(&mut chars, ':') {
                    chars.next();
                } else if let Some((name, end)) = ascii_param_name_at(script, i + 1) {
                    if copied < i {
                        pieces.push(Piece::Verbatim(&script[copied..i]));
                    }
                    pieces.push(Piece::Param(name));
                    copied = end;
                    advance_to(&mut chars, end);
                }
            }
            // A whole word at once, so that a `$` inside an identifier never opens a dollar quote and only a
            // free-standing `E` or `q` prefixes a string.
            c if c.is_alphanumeric() || c == '_' => {
                let mut end = i + c.len_utf8();
                while let Some(&(j, next)) = chars.peek() {
                    if !(next.is_alphanumeric() || next == '_' || next == '$') {
                        break;
                    }
                    end = j + next.len_utf8();
                    chars.next();
                }
                let word = &script[i..end];
                if !next_is(&mut chars, '\'') {
                    continue;
                }
                if dialect.e_strings && word.eq_ignore_ascii_case("e") {
                    chars.next();
                    skip_quoted(&mut chars, '\'', true);
                } else if dialect.q_quotes && (word.eq_ignore_ascii_case("q") || word.eq_ignore_ascii_case("nq")) {
                    chars.next();
                    skip_q_quote(script, &mut chars);
                }
            }
            _ => {}
        }
    }

    if copied < script.len() {
        pieces.push(Piece::Verbatim(&script[copied..]));
    }
    pieces
}

fn next_is(chars: &mut Chars<'_>, expected: char) -> bool {
    chars.peek().is_some_and(|&(_, c)| c == expected)
}

fn advance_to(chars: &mut Chars<'_>, end: usize) {
    while chars.peek().is_some_and(|&(j, _)| j < end) {
        chars.next();
    }
}

/// Consumes up to and including the closing quote. A doubled closing quote stays inside.
fn skip_quoted(chars: &mut Chars<'_>, close: char, backslash_escapes: bool) {
    while let Some((_, c)) = chars.next() {
        if backslash_escapes && c == '\\' {
            chars.next();
        } else if c == close {
            if !next_is(chars, close) {
                return;
            }
            chars.next();
        }
    }
}

fn skip_line(chars: &mut Chars<'_>) {
    for (_, c) in chars.by_ref() {
        if c == '\n' || c == '\r' {
            return;
        }
    }
}

/// Called with the opening `/*` already consumed.
fn skip_block_comment(chars: &mut Chars<'_>, nested: bool) {
    let mut depth = 1usize;
    while let Some((_, c)) = chars.next() {
        if c == '*' && next_is(chars, '/') {
            chars.next();
            depth -= 1;
            if depth == 0 {
                return;
            }
        } else if nested && c == '/' && next_is(chars, '*') {
            chars.next();
            depth += 1;
        }
    }
}

/// The `$$` or `$tag$` that `rest` starts with, if it starts with one. `$1` is not one.
fn dollar_delimiter(rest: &str) -> Option<&str> {
    for (j, c) in rest.char_indices().skip(1) {
        if c == '$' {
            return Some(&rest[..=j]);
        }
        let tag_char = c == '_' || c.is_alphabetic() || (j > 1 && c.is_ascii_digit());
        if !tag_char {
            return None;
        }
    }
    None
}

/// Called with `q'` already consumed: the next character picks the delimiter, which closes before a `'`.
fn skip_q_quote(script: &str, chars: &mut Chars<'_>) {
    let Some((at, open)) = chars.next() else { return };
    let close = match open {
        '[' => ']',
        '{' => '}',
        '(' => ')',
        '<' => '>',
        other => other,
    };
    let body = at + open.len_utf8();
    let terminator = format!("{close}'");
    let end = script[body..].find(&terminator).map_or(script.len(), |found| body + found + terminator.len());
    advance_to(chars, end);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names<'a>(script: &'a str, dialect: &Dialect) -> Vec<&'a str> {
        scan(script, dialect)
            .into_iter()
            .filter_map(|piece| match piece {
                Piece::Param(name) => Some(name),
                Piece::Verbatim(_) => None,
            })
            .collect()
    }

    fn rebuilt(script: &str, dialect: &Dialect) -> String {
        scan(script, dialect)
            .into_iter()
            .map(|piece| match piece {
                Piece::Param(name) => format!(":{name}"),
                Piece::Verbatim(text) => text.to_string(),
            })
            .collect()
    }

    const ALL: [&Dialect; 6] = [
        &Dialect::STANDARD,
        &Dialect::POSTGRES,
        &Dialect::SQLITE,
        &Dialect::MYSQL,
        &Dialect::MSSQL,
        &Dialect::ORACLE,
    ];

    #[test]
    fn every_dialect_ignores_literals_quoted_identifiers_and_comments() {
        for script in [
            "WHERE tag = 'a:b' AND x = :x",
            "-- filter by :vin\nWHERE x = :x",
            "/* :old_param */ WHERE x = :x",
            "SELECT \"weird:name\" FROM t WHERE x = :x",
            "to_char(ts, 'HH24:MI') = :x",
            "'it''s :y' = :x",
            "'José :y' = :x -- :é",
        ] {
            for dialect in ALL {
                assert_eq!(names(script, dialect), vec!["x"], "{script} under {dialect:?}");
                assert_eq!(rebuilt(script, dialect), script);
            }
        }
    }

    #[test]
    fn a_json_literal_cast_is_not_a_placeholder() {
        assert!(names("SELECT '{\"a\":true}'::jsonb", &Dialect::POSTGRES).is_empty());
    }

    #[test]
    fn unterminated_literals_and_comments_run_to_the_end_without_panicking() {
        for script in [
            "':a", "\":a", "/* :a", "-- :a", "`:a", "[:a", "$$ :a", "$é$ :a", "q'[ :a", "q'", "E'\\", "'\\", "/*", "$", ":",
        ] {
            for dialect in ALL {
                assert_eq!(rebuilt(script, dialect), script, "{script} under {dialect:?}");
            }
        }
        assert!(names("':a", &Dialect::STANDARD).is_empty());
    }

    #[test]
    fn backslash_escapes_apply_to_mysql_and_postgres_e_strings_only() {
        assert_eq!(names(r"'it\'s :y' = :x", &Dialect::MYSQL), vec!["x"]);
        assert_eq!(names(r#""say \":y" = :x"#, &Dialect::MYSQL), vec!["x"]);
        assert_eq!(names(r"E'it\'s :y' = :x", &Dialect::POSTGRES), vec!["x"]);
        assert_eq!(names(r"e'it\'s :y' = :x", &Dialect::POSTGRES), vec!["x"]);
        assert_eq!(names(r"'a\' = :x", &Dialect::POSTGRES), vec!["x"]);
        // An `e` that ends a longer word is not a prefix.
        assert_eq!(names(r"type'a\' = :x", &Dialect::POSTGRES), vec!["x"]);
    }

    #[test]
    fn postgres_dollar_quotes() {
        assert_eq!(names("$$ :y $$ || :x", &Dialect::POSTGRES), vec!["x"]);
        assert_eq!(names("$fn$ $$ :y $fn$ || :x", &Dialect::POSTGRES), vec!["x"]);
        assert_eq!(names("$1 = :x AND $2 = :z", &Dialect::POSTGRES), vec!["x", "z"]);
        assert_eq!(names("a$$ = :x", &Dialect::POSTGRES), vec!["x"], "`$` inside an identifier opens nothing");
    }

    #[test]
    fn block_comments_nest_on_postgres_and_mssql_only() {
        let script = "/* a /* :x */ :y */ :z";
        assert_eq!(names(script, &Dialect::POSTGRES), vec!["z"]);
        assert_eq!(names(script, &Dialect::MSSQL), vec!["z"]);
        assert_eq!(names(script, &Dialect::SQLITE), vec!["y", "z"]);
    }

    #[test]
    fn mysql_comment_forms() {
        assert_eq!(names("# :y\n:x", &Dialect::MYSQL), vec!["x"]);
        assert_eq!(names("a--:x", &Dialect::MYSQL), vec!["x"]);
        assert_eq!(names("a --\t:y\n:x", &Dialect::MYSQL), vec!["x"]);
        assert_eq!(names("/*!50100 AND a = :x */", &Dialect::MYSQL), vec!["x"]);
        assert_eq!(names("`col:y` = :x", &Dialect::MYSQL), vec!["x"]);
    }

    #[test]
    fn bracket_identifiers_on_mssql_and_sqlite_but_not_postgres() {
        assert_eq!(names("[col:y] = :x", &Dialect::MSSQL), vec!["x"]);
        assert_eq!(names("[a]]:y] = :x", &Dialect::MSSQL), vec!["x"]);
        assert_eq!(names("[col:y] = :x", &Dialect::SQLITE), vec!["x"]);
        assert_eq!(names("arr[:lo] ", &Dialect::POSTGRES), vec!["lo"]);
        assert_eq!(names("::name", &Dialect::MSSQL), vec!["name"]);
    }

    #[test]
    fn oracle_q_quotes() {
        for script in [
            "q'[it's :y]' = :x",
            "Q'{it's :y}' = :x",
            "nq'(it's :y)' = :x",
            "q'<it's :y>' = :x",
            "q'!it's :y!' = :x",
        ] {
            assert_eq!(names(script, &Dialect::ORACLE), vec!["x"], "{script}");
        }
    }
}
