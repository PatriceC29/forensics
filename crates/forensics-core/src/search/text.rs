//! Advanced search ("Recherche avancée"): terms looked for in the text of the
//! case's documents -- files, mail messages, artefacts -- each on its own.
//! A term is one line of what the user typed: whole words in sequence,
//! accents and case aside, as the full-text index matches them (`*` and `?`
//! are no wildcards), or after `re:` a regular expression over the text as it
//! is (case aside, like the words; accents are matched as written -- add
//! `(?-i)` to the expression for the case too). The index can tell which documents hold a term's words (`fts_query`, in
//! the index's own grammar: `fulltext::parse`);
//! the matches themselves -- how many, where, the text around -- are always
//! found here, in the text, so a search gives the same with or without it.

use regex::{Regex, RegexBuilder};

use crate::case::artifact_query::fold;

/// A term, as typed and as looked for.
#[derive(Debug, Clone)]
pub struct TextTerm {
    /// The line as typed.
    pub text: String,
    pub kind: TermKind,
}

#[derive(Debug, Clone)]
pub enum TermKind {
    /// Whole words in sequence, folded.
    Words(Vec<String>),
    Regex(Regex),
}

impl TextTerm {
    pub fn is_regex(&self) -> bool {
        matches!(self.kind, TermKind::Regex(_))
    }
}

/// One character as the index reads it: lower case, accents removed -- never
/// a letter made into two (`œ`, `ß` stay, as SQLite's `unicode61` keeps them).
fn fold_char(c: char) -> char {
    let mut buf = [0u8; 4];
    let folded = fold(c.encode_utf8(&mut buf));
    let mut chars = folded.chars();
    match (chars.next(), chars.next()) {
        (Some(one), None) => one,
        _ => c.to_lowercase().next().unwrap_or(c),
    }
}

/// A combining mark (an accent written apart, `e` + U+0301, as macOS writes
/// names): part of its word and dropped from it, as `unicode61` with
/// `remove_diacritics` does -- a word written either way is the same word.
fn is_mark(c: char) -> bool {
    matches!(c,
        '\u{300}'..='\u{36f}'
        | '\u{1ab0}'..='\u{1aff}'
        | '\u{1dc0}'..='\u{1dff}'
        | '\u{20d0}'..='\u{20ff}'
        | '\u{fe20}'..='\u{fe2f}')
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || is_mark(c)
}

/// The letters of a word as the index keeps them: folded, marks dropped.
fn folded(word: &str) -> impl Iterator<Item = char> + '_ {
    word.chars().filter(|&c| !is_mark(c)).map(fold_char)
}

/// The words of `s`, folded.
fn words(s: &str) -> Vec<String> {
    s.split(|c: char| !is_word_char(c))
        .filter(|w| !w.is_empty())
        .map(|w| folded(w).collect::<String>())
        .filter(|w| !w.is_empty())
        .collect()
}

/// Which lines of a search are regular expressions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegexMode {
    /// Every line is an expression ("Expression régulière").
    pub all: bool,
    /// A line after `re:` is one ("si précédé de re:").
    pub prefixed: bool,
}

impl Default for RegexMode {
    /// What the search always did: `re:` introduces an expression.
    fn default() -> Self {
        RegexMode {
            all: false,
            prefixed: true,
        }
    }
}

/// The terms of `input` with the default [`RegexMode`].
pub fn parse_terms(input: &str) -> Result<Vec<TextTerm>, String> {
    parse_terms_with(input, RegexMode::default())
}

/// The terms of `input`, one per non-empty line. `Err`: a line whose regular
/// expression does not compile, with why; a line with no word, skipped. A
/// term's `text` is its canonical form -- `re:` and the expression for an
/// expression, however it was asked for, the words for words -- so that a
/// stored term is read again as it was searched, whatever the mode then.
pub fn parse_terms_with(input: &str, mode: RegexMode) -> Result<Vec<TextTerm>, String> {
    let mut out = Vec::new();
    for line in input.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let prefixed = mode.prefixed && line.starts_with("re:");
        if mode.all || prefixed {
            let pattern = if prefixed { &line[3..] } else { line };
            if pattern.trim().is_empty() {
                return Err(format!("{line} : expression vide"));
            }
            let re = RegexBuilder::new(pattern)
                .case_insensitive(true)
                .build()
                .map_err(|e| format!("{line} : {e}"))?;
            out.push(TextTerm {
                text: format!("re:{pattern}"),
                kind: TermKind::Regex(re),
            });
        } else {
            let w = words(line);
            if !w.is_empty() {
                // A line starting with `re:` that is no expression here is
                // written as its words: stored with the prefix it would be
                // read as one.
                let text = if line.starts_with("re:") {
                    w.join(" ")
                } else {
                    line.to_string()
                };
                out.push(TextTerm {
                    text,
                    kind: TermKind::Words(w),
                });
            }
        }
    }
    Ok(out)
}

/// The full-text index's query for `term`: every one of its words, anywhere in
/// the document. Never a phrase: a phrase does not run from one column of the
/// index to the next (a title ending in `rapport`, a body beginning with
/// `confidentiel`), while the text read again (title, people, body, files end
/// to end) does -- the index says which documents to read, the reading which
/// hold the words in order. `None` for a regular expression (the index
/// cannot tell).
pub fn fts_query(term: &TextTerm) -> Option<String> {
    match &term.kind {
        TermKind::Words(w) => Some(
            w.iter()
                .map(|w| format!("\"{w}\""))
                .collect::<Vec<_>>()
                .join(" "),
        ),
        TermKind::Regex(_) => None,
    }
}

/// A match: where it is in characters (what is stored and shown) and in
/// bytes (where its text is read).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    pub start: usize,
    pub len: usize,
    bytes: (usize, usize),
}

/// A document's text, read once for all the terms: the text and where its
/// words are (bytes) -- the words are folded as they are compared, nothing
/// copied (a 4 MiB text costs its words' places, not a string each).
pub struct Prepared {
    text: String,
    spans: Vec<(usize, usize)>,
}

impl Prepared {
    pub fn new(text: String) -> Self {
        let mut spans = Vec::new();
        let mut start = None;
        for (i, c) in text.char_indices() {
            match (is_word_char(c), start) {
                (true, None) => start = Some(i),
                (false, Some(s)) => {
                    spans.push((s, i));
                    start = None;
                }
                _ => {}
            }
        }
        if let Some(s) = start {
            spans.push((s, text.len()));
        }
        Prepared { text, spans }
    }

    /// Whether the word at span `i` is `word` (already folded).
    fn word_is(&self, i: usize, word: &str) -> bool {
        let (s, e) = self.spans[i];
        folded(&self.text[s..e]).eq(word.chars())
    }

    /// How many times `term` is in the text, and the first `keep` of them.
    pub fn find(&self, term: &TextTerm, keep: usize) -> (u64, Vec<Match>) {
        self.find_after(term, keep, 0)
    }

    /// The text's length in characters.
    pub fn char_len(&self) -> usize {
        self.text.chars().count()
    }

    /// As `find`, leaving out the matches that end within the first `skip`
    /// characters -- the start of a piece that repeats the end of the one
    /// before, where they were counted.
    pub fn find_after(&self, term: &TextTerm, keep: usize, skip: usize) -> (u64, Vec<Match>) {
        let skip_byte = self
            .text
            .char_indices()
            .nth(skip)
            .map_or(self.text.len(), |(i, _)| i);
        let mut count = 0u64;
        let mut kept: Vec<(usize, usize)> = Vec::new();
        match &term.kind {
            TermKind::Words(w) => {
                let n = w.len();
                let mut i = 0;
                while n > 0 && i + n <= self.spans.len() {
                    if (0..n).all(|k| self.word_is(i + k, &w[k])) {
                        let (s, e) = (self.spans[i].0, self.spans[i + n - 1].1);
                        if e > skip_byte {
                            count += 1;
                            if kept.len() < keep {
                                kept.push((s, e));
                            }
                        }
                        i += n;
                    } else {
                        i += 1;
                    }
                }
            }
            TermKind::Regex(re) => {
                for m in re.find_iter(&self.text) {
                    if m.as_str().is_empty() || m.end() <= skip_byte {
                        continue;
                    }
                    count += 1;
                    if kept.len() < keep {
                        kept.push((m.start(), m.end()));
                    }
                }
            }
        }
        // Byte offsets to characters, walking forward once (in order).
        let (mut byte, mut ch) = (0usize, 0usize);
        let mut to_char = |target: usize| {
            ch += self.text[byte..target].chars().count();
            byte = target;
            ch
        };
        let matches = kept
            .into_iter()
            .map(|(s, e)| {
                let start = to_char(s);
                Match {
                    start,
                    len: to_char(e) - start,
                    bytes: (s, e),
                }
            })
            .collect();
        (count, matches)
    }

    /// The text around `m`, `width` characters each side, controls as
    /// spaces: `(before, matched, after)`.
    pub fn context(&self, m: &Match, width: usize) -> (String, String, String) {
        let clean = |s: &str| -> String {
            s.chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect()
        };
        let (s, e) = m.bytes;
        let from = if width == 0 {
            s
        } else {
            self.text[..s]
                .char_indices()
                .rev()
                .nth(width - 1)
                .map_or(0, |(i, _)| i)
        };
        let to = self.text[e..]
            .char_indices()
            .nth(width)
            .map_or(self.text.len(), |(i, _)| e + i);
        (
            clean(&self.text[from..s]),
            clean(&self.text[s..e]),
            clean(&self.text[e..to]),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(input: &str) -> TextTerm {
        parse_terms(input).unwrap().remove(0)
    }

    #[test]
    fn a_term_is_whole_words_in_sequence_accents_and_case_aside() {
        let doc = Prepared::new(
            "Le Contrat de bail, réglé. Un contrat-de-bail ; contrats de bail".into(),
        );
        let (count, at) = doc.find(&one("contrat de BAIL"), 10);
        assert_eq!(count, 2, "the plural is another word");
        let (before, matched, _) = doc.context(&at[0], 3);
        assert_eq!(
            (before.as_str(), matched.as_str()),
            ("Le ", "Contrat de bail")
        );
        assert_eq!(doc.find(&one("regle"), 10).0, 1);
        assert_eq!(doc.find(&one("contra"), 10).0, 0, "no prefix");
    }

    #[test]
    fn wildcards_are_not_wildcards_and_letters_are_never_split() {
        let doc = Prepared::new("cœur, coeur ; fact* facture".into());
        assert_eq!(
            doc.find(&one("coeur"), 10).0,
            1,
            "œ stays œ, as in the index"
        );
        assert_eq!(doc.find(&one("cœur"), 10).0, 1);
        assert_eq!(
            doc.find(&one("fact*"), 10).0,
            1,
            "the word fact, the star is punctuation"
        );
    }

    #[test]
    fn a_regular_expression_is_matched_on_the_text_as_it_is() {
        let doc = Prepared::new("Facture n° 42, facture n° 7 ; 1234".into());
        let (count, at) = doc.find(&one(r"re:n° \d+"), 1);
        assert_eq!(count, 2);
        assert_eq!(
            (at[0].start, at[0].len),
            (8, 5),
            "positions in characters, ° included"
        );
        assert!(parse_terms("re:(").is_err());
        assert!(parse_terms("re:  ").is_err(), "an empty expression");
        assert!(fts_query(&one("re:x")).is_none());
        assert_eq!(
            fts_query(&one("Contrat  de-bail")).as_deref(),
            Some("\"contrat\" \"de\" \"bail\"")
        );
    }

    /// The case reported: "el wadi" found "El Wadi" as words, `re:el.?wadi` found
    /// nothing -- an expression is case-insensitive too, `(?-i)` makes it
    /// exact.
    #[test]
    fn an_expression_ignores_the_case_like_the_words() {
        let doc = Prepared::new("Village d'El Wadi ; el-wadi ; EL  WADI ; Elwadi".into());
        assert_eq!(doc.find(&one("el wadi"), 1).0, 3, "as words");
        // `.?` is one character at most: "EL  WADI" (two spaces) is for the words only.
        assert_eq!(doc.find(&one("re:el.?wadi"), 1).0, 3, "as an expression");
        assert_eq!(doc.find(&one("re:(?-i)El.?Wadi"), 1).0, 1, "case asked for");
    }

    /// The two ways to ask for an expression: every line (`all`), or the lines
    /// after `re:` (`prefixed`, what the search always did); a term keeps its
    /// canonical form (`re:` first) so it is read again as it was searched.
    #[test]
    fn a_line_is_an_expression_when_the_mode_says_so() {
        let kinds = |input: &str, all, prefixed| -> Vec<(String, bool)> {
            parse_terms_with(input, RegexMode { all, prefixed })
                .unwrap()
                .into_iter()
                .map(|t| (t.text.clone(), t.is_regex()))
                .collect()
        };
        let input = "re:fact\\w+\nel.?wadi\nre: Votre commande";
        // Default: only what follows `re:` (a space after it is part of the expression).
        assert_eq!(
            kinds(input, false, true),
            [
                ("re:fact\\w+".to_string(), true),
                ("el.?wadi".to_string(), false),
                ("re: Votre commande".to_string(), true),
            ]
        );
        // Every line an expression: `re:` is dropped where it is the prefix, and
        // kept as text where the prefix does not count.
        assert_eq!(
            kinds(input, true, true),
            [
                ("re:fact\\w+".to_string(), true),
                ("re:el.?wadi".to_string(), true),
                ("re: Votre commande".to_string(), true),
            ]
        );
        assert_eq!(
            kinds("re:x\ny", true, false)[0],
            ("re:re:x".to_string(), true)
        );
        // No expression at all: `re:` is part of the words, stored as words.
        assert_eq!(
            kinds("re:fact\nRe: Votre commande", false, false),
            [
                ("re fact".to_string(), false),
                ("Re: Votre commande".to_string(), false)
            ]
        );
        // A canonical form read again gives the same term, in any mode.
        for mode in [(false, true), (true, true), (true, false), (false, false)] {
            for (text, is_regex) in kinds(input, mode.0, mode.1) {
                let again = parse_terms(&text).unwrap();
                assert_eq!(again.len(), 1, "{text}");
                assert_eq!(again[0].is_regex(), is_regex, "{text}");
            }
        }
        assert!(parse_terms_with(
            "(",
            RegexMode {
                all: true,
                prefixed: true
            }
        )
        .is_err());
    }

    /// An accent written apart (`e` + U+0301, as macOS writes names) is part
    /// of its word, as the index reads it: the word is found either way.
    #[test]
    fn a_word_with_its_accents_written_apart_is_the_same_word() {
        let doc = Prepared::new("Le re\u{301}gle\u{301}ment, réglé.".into());
        assert_eq!(doc.find(&one("reglement"), 10).0, 1);
        let (count, at) = doc.find(&one("réglé"), 10);
        assert_eq!(count, 1);
        assert_eq!((at[0].start, at[0].len), (16, 5));
        assert_eq!(doc.find(&one("re\u{301}gle\u{301}"), 10).0, 1);
    }

    /// The start of a piece repeating the end of the one before: a match
    /// wholly in it was counted there, one reaching past it is counted here.
    #[test]
    fn matches_within_the_repeated_start_are_left_out() {
        let doc = Prepared::new("bail contrat de | bail contrat".into());
        assert_eq!(doc.find(&one("contrat"), 10).0, 2);
        // "bail contrat" repeated: the first "contrat" (5..12) is left out.
        let (count, at) = doc.find_after(&one("contrat"), 10, 12);
        assert_eq!((count, at[0].start), (1, 23));
        // Starting in the repeated part, ending past it: counted.
        assert_eq!(doc.find_after(&one("contrat de"), 10, 12).0, 1);
        assert_eq!(doc.find_after(&one("re:con\\w+"), 10, 12).0, 1);
        assert_eq!(doc.char_len(), 30);
    }

    #[test]
    fn the_context_is_cut_in_characters_on_each_side() {
        let doc = Prepared::new("àéî mot ôù\u{7}x".into());
        let (_, at) = doc.find(&one("mot"), 1);
        assert_eq!(
            doc.context(&at[0], 2),
            ("î ".into(), "mot".into(), " ô".into())
        );
        assert_eq!(
            doc.context(&at[0], 99),
            ("àéî ".into(), "mot".into(), " ôù x".into())
        );
    }

    #[test]
    fn each_line_is_a_term_and_empty_ones_are_skipped() {
        let terms = parse_terms("facture\n\n  re:\\d{4}  \n--\nbail").unwrap();
        let texts: Vec<&str> = terms.iter().map(|t| t.text.as_str()).collect();
        assert_eq!(texts, ["facture", r"re:\d{4}", "bail"]);
    }
}
