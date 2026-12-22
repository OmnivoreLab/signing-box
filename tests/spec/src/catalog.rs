//! RULES.md parsing, `// covers:` scanning of test sources, and libtest output parsing.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub const LEVELS: &[&str] = &[
    "contract",
    "component",
    "stack",
    "infra",
    "ci",
    "aws",
    "process",
];
/// Tag for tests that check the suite itself (fixtures, catalog) rather than a specification rule.
pub const SUITE_TAG: &str = "SUITE";

#[derive(Clone, Debug, PartialEq)]
pub struct Rule {
    pub id: String,
    pub section: String,
    pub text: String,
    pub source: String,
    pub levels: Vec<String>,
    pub owners: String,
}

impl Rule {
    pub fn is_process_only(&self) -> bool {
        self.levels.iter().all(|l| l == "process")
    }
}

fn valid_id(id: &str) -> bool {
    let mut parts = id.splitn(3, '-');
    parts.next() == Some("SPEC")
        && parts
            .next()
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_uppercase()))
        && parts.next().is_some_and(|n| {
            !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) && !n.starts_with('0')
        })
}

/// Parses every `| SPEC-… |` table row. Errors on malformed rows, unknown levels or duplicate IDs.
pub fn parse_rules(md: &str) -> Result<Vec<Rule>, String> {
    let mut out: Vec<Rule> = Vec::new();
    let mut seen = BTreeSet::new();
    for (n, line) in md.lines().enumerate() {
        let l = line.trim();
        if !l.starts_with("| SPEC-") {
            continue;
        }
        let inner = l
            .strip_prefix('|')
            .and_then(|s| s.strip_suffix('|'))
            .ok_or_else(|| format!("RULES.md:{}: row must start and end with |", n + 1))?;
        let cells: Vec<&str> = inner.split(" | ").map(str::trim).collect();
        if cells.len() != 5 {
            return Err(format!(
                "RULES.md:{}: expected 5 cells (ID, Rule, Source, Level, Owner), got {}",
                n + 1,
                cells.len()
            ));
        }
        let id = cells[0].to_string();
        if !valid_id(&id) {
            return Err(format!("RULES.md:{}: bad rule id {id:?}", n + 1));
        }
        if !seen.insert(id.clone()) {
            return Err(format!("RULES.md:{}: duplicate rule id {id}", n + 1));
        }
        let levels: Vec<String> = cells[3]
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if levels.is_empty() || levels.iter().any(|l| !LEVELS.contains(&l.as_str())) {
            return Err(format!(
                "RULES.md:{}: {id}: bad level list {:?}",
                n + 1,
                cells[3]
            ));
        }
        if cells[1].is_empty() || cells[2].is_empty() || cells[4].is_empty() {
            return Err(format!("RULES.md:{}: {id}: empty cell", n + 1));
        }
        let section = id.split('-').nth(1).unwrap_or_default().to_string();
        out.push(Rule {
            id,
            section,
            text: cells[1].into(),
            source: cells[2].into(),
            levels,
            owners: cells[4].into(),
        });
    }
    if out.is_empty() {
        return Err("RULES.md: no rules found".into());
    }
    Ok(out)
}

/// One `#[test]` function in `tests/*.rs`, with the rule IDs its `// covers:` lines name.
#[derive(Clone, Debug, PartialEq)]
pub struct TestRef {
    /// File stem = libtest binary name, e.g. `passkeys`.
    pub binary: String,
    pub name: String,
    pub covers: Vec<String>,
    pub ignored: bool,
    pub line: usize,
    /// The level the whole file tests at (`//! level: <level>` in its header), one of [`LEVELS`].
    pub level: String,
}

impl TestRef {
    pub fn qualified(&self) -> String {
        format!("{}::{}", self.binary, self.name)
    }
}

/// Scans one test source. Tests must be top-level `fn`s; `// covers:` lines (one or more) sit above
/// the attributes of the test they describe. Returns an error for a `covers:` line that is not
/// followed by a `#[test]` fn.
pub fn scan_source(binary: &str, src: &str) -> Result<Vec<TestRef>, String> {
    let level = src
        .lines()
        .find_map(|l| l.trim().strip_prefix("//! level:"))
        .map(|l| l.trim().to_string())
        .ok_or_else(|| format!("tests/{binary}.rs: missing `//! level: <level>` header line"))?;
    if !LEVELS.contains(&level.as_str()) || level == "process" {
        return Err(format!("tests/{binary}.rs: bad level {level:?}"));
    }
    let mut out = Vec::new();
    let mut covers: Vec<String> = Vec::new();
    let mut covers_line = 0usize;
    let mut is_test = false;
    let mut ignored = false;
    for (n, raw) in src.lines().enumerate() {
        let l = raw.trim();
        if let Some(rest) = l.strip_prefix("// covers:") {
            if covers.is_empty() {
                covers_line = n + 1;
            }
            covers.extend(
                rest.split(|c: char| c == ',' || c.is_whitespace())
                    .filter(|s| !s.is_empty())
                    .map(String::from),
            );
            continue;
        }
        if l == "#[test]" {
            is_test = true;
            continue;
        }
        if l.starts_with("#[ignore") {
            ignored = true;
            continue;
        }
        if l.is_empty()
            || l.starts_with("///")
            || l.starts_with("#[")
            || (l.starts_with("//") && !covers.is_empty())
        {
            continue;
        }
        let fn_name = l
            .strip_prefix("pub fn ")
            .or_else(|| l.strip_prefix("fn "))
            .map(|r| r.split(['(', '<']).next().unwrap_or("").trim().to_string());
        match fn_name {
            Some(name) if is_test => out.push(TestRef {
                binary: binary.into(),
                name,
                covers: std::mem::take(&mut covers),
                ignored,
                line: n + 1,
                level: level.clone(),
            }),
            _ if !covers.is_empty() => {
                return Err(format!(
                    "tests/{binary}.rs:{covers_line}: `// covers:` is not followed by a #[test] fn"
                ))
            }
            _ => {}
        }
        is_test = false;
        ignored = false;
    }
    if !covers.is_empty() {
        return Err(format!(
            "tests/{binary}.rs:{covers_line}: dangling `// covers:`"
        ));
    }
    Ok(out)
}

pub fn scan_tests_dir(dir: &Path) -> Result<Vec<TestRef>, String> {
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "rs"))
        .collect();
    files.sort();
    let mut out = Vec::new();
    for f in files {
        let stem = f
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_string();
        let src = std::fs::read_to_string(&f).map_err(|e| format!("{}: {e}", f.display()))?;
        out.extend(scan_source(&stem, &src)?);
    }
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    Pass,
    /// Waiting for a component, the stack or AWS; the string names the blocker.
    Pending(String),
    /// Real failure; the string is the first line of the panic message.
    Fail(String),
    /// Present in source but absent from the results (not compiled or not run).
    NotRun,
}

impl Status {
    pub fn label(&self) -> String {
        match self {
            Status::Pass => "PASS".into(),
            Status::Pending(b) => format!("PENDING({b})"),
            Status::Fail(_) => "FAIL".into(),
            Status::NotRun => "NOT RUN".into(),
        }
    }
    /// Higher = worse; a rule's status is its worst test's.
    pub fn severity(&self) -> u8 {
        match self {
            Status::Pass => 0,
            Status::Pending(_) => 1,
            Status::NotRun => 2,
            Status::Fail(_) => 3,
        }
    }
}

/// Parses the **stdout** of `cargo test -- --include-ignored` into test name → status.
///
/// Only stdout: cargo prints its `Running …` lines to stderr, and mixing the two streams interleaves
/// them unpredictably. Results are keyed by bare test name, which the suite requires to be unique
/// across `tests/*.rs` (`suite::every_test_names_known_rules`). A failure whose panic message starts
/// with `PENDING(<blocker>)` is reported as pending, not failed.
pub fn parse_results(stdout: &str) -> BTreeMap<String, Status> {
    let mut out = BTreeMap::new();
    let mut failure_text: BTreeMap<String, String> = BTreeMap::new();
    let mut current_block: Option<String> = None;
    for line in stdout.lines() {
        let t = line.trim();
        // Inside a captured failure block, lines are test output, never results.
        if let (None, Some(rest)) = (&current_block, t.strip_prefix("test ")) {
            if let Some((name, result)) = rest.rsplit_once(" ... ") {
                let st = if result.starts_with("ok") {
                    Some(Status::Pass)
                } else if result.starts_with("FAILED") {
                    Some(Status::Fail(String::new()))
                } else {
                    None // "ignored": only when run without --include-ignored
                };
                if let Some(st) = st {
                    out.insert(name.trim().to_string(), st);
                }
                continue;
            }
        }
        if let Some(name) = t
            .strip_prefix("---- ")
            .and_then(|r| r.strip_suffix(" stdout ----"))
        {
            current_block = Some(name.to_string());
            continue;
        }
        if t == "failures:" || t.starts_with("test result:") || t.starts_with("running ") {
            current_block = None;
            continue;
        }
        if let Some(k) = &current_block {
            let e = failure_text.entry(k.clone()).or_default();
            e.push_str(line);
            e.push('\n');
        }
    }
    for (k, text) in failure_text {
        if let Some(Status::Fail(msg)) = out.get_mut(&k) {
            let first = first_panic_line(&text);
            match first.strip_prefix("PENDING(") {
                Some(rest) => {
                    let blocker = rest.split(')').next().unwrap_or("?").to_string();
                    out.insert(k, Status::Pending(blocker));
                }
                None => *msg = first,
            }
        }
    }
    out
}

fn first_panic_line(text: &str) -> String {
    let mut lines = text.lines();
    while let Some(l) = lines.next() {
        if l.contains("panicked at") {
            if let Some(next) = lines.next() {
                return next.trim().chars().take(200).collect();
            }
        }
    }
    text.lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim()
        .chars()
        .take(200)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_validate() {
        assert!(valid_id("SPEC-PK-12"));
        for bad in [
            "SPEC-pk-1",
            "SPEC-PK-",
            "SPEC-PK-01",
            "PK-1",
            "SPEC--1",
            "SPEC-PK-1a",
        ] {
            assert!(!valid_id(bad), "{bad}");
        }
    }

    #[test]
    fn rows_parse_and_duplicates_fail() {
        let md = "| SPEC-PK-1 | r | F:2 | contract, stack | keys-passkeys |\n| SPEC-PK-2 | r | S:x | process | maintainers |\n";
        let r = parse_rules(md).unwrap();
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].levels, vec!["contract", "stack"]);
        assert!(r[1].is_process_only());
        assert!(parse_rules(&format!("{md}| SPEC-PK-1 | r | s | stack | o |\n")).is_err());
        assert!(parse_rules("| SPEC-PK-3 | r | s | nowhere | o |\n").is_err());
    }

    #[test]
    fn covers_bind_to_next_test() {
        let src = "//! level: stack\n// covers: SPEC-PK-1, SPEC-PK-2\n#[test]\n#[ignore = \"spec\"]\nfn a() {}\n\nfn helper() {}\n// covers: SUITE\n#[test]\nfn b() {}\n#[test]\nfn c() {}\n";
        let t = scan_source("x", src).unwrap();
        assert_eq!(t.len(), 3);
        assert_eq!(
            (t[0].name.as_str(), t[0].covers.clone(), t[0].ignored),
            ("a", vec!["SPEC-PK-1".to_string(), "SPEC-PK-2".into()], true)
        );
        assert_eq!((t[1].name.as_str(), t[1].ignored), ("b", false));
        assert!(t[2].covers.is_empty());
        assert!(scan_source(
            "x",
            "//! level: stack\n// covers: SPEC-PK-1\nfn helper() {}\n"
        )
        .is_err());
        assert!(
            scan_source("x", "#[test]\nfn a() {}\n").is_err(),
            "a file needs a level header"
        );
        assert!(
            scan_source("x", "//! level: process\n").is_err(),
            "tests are never process level"
        );
        assert_eq!(t[0].level, "stack");
    }

    #[test]
    fn results_classify_pending_and_fail() {
        let out = "\nrunning 4 tests\ntest a ... ok\ntest b ... FAILED\ntest c ... FAILED\ntest d ... FAILED\n\nfailures:\n\n---- b stdout ----\n\nthread 'b' panicked at tests/passkeys.rs:9:5:\nPENDING(box-main): no box\n\n---- c stdout ----\n\nthread 'c' panicked at tests/passkeys.rs:12:5:\nexpected refusal\nmore\n\n---- d stdout ----\n\nthread 'd' panicked at tests/passkeys.rs:14:5:\nreal failure mentioning PENDING(x) later\n\nfailures:\n    b\n    c\n    d\n\ntest result: FAILED. 1 passed; 3 failed\n\nrunning 1 test\ntest e ... ok\n";
        let r = parse_results(out);
        assert_eq!(r["a"], Status::Pass);
        assert_eq!(r["b"], Status::Pending("box-main".into()));
        assert_eq!(r["c"], Status::Fail("expected refusal".into()));
        assert!(
            matches!(r["d"], Status::Fail(_)),
            "PENDING only counts at the start of the panic message"
        );
        assert_eq!(r["e"], Status::Pass);
    }
}

/// A rule's state in COVERAGE.md.
#[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Copy, Debug)]
pub enum RuleState {
    /// Every level the rule lists (except `process`) has tests, and all of them pass.
    Pass,
    /// Every test that exists passes, but some listed level has no test yet.
    Partial,
    /// Some test waits for a component, the stack or AWS.
    Pending,
    /// No test at all.
    Uncovered,
    NotRun,
    Fail,
    /// Not automatable; the procedure is named in RULES.md.
    Process,
}

impl RuleState {
    pub fn label(self) -> &'static str {
        match self {
            RuleState::Pass => "PASS",
            RuleState::Partial => "PARTIAL",
            RuleState::Pending => "PENDING",
            RuleState::Uncovered => "UNCOVERED",
            RuleState::NotRun => "NOT RUN",
            RuleState::Fail => "FAIL",
            RuleState::Process => "PROCESS",
        }
    }
}

/// A rule's state from its tests (each with its level and status), and the listed levels that have
/// no test. A rule is PASS only when every listed level other than `process` has a passing test and
/// nothing fails or waits; tests at levels the rule does not list never make it PASS.
pub fn rule_state(rule: &Rule, tests: &[(&TestRef, Status)]) -> (RuleState, Vec<String>) {
    let required: Vec<&String> = rule.levels.iter().filter(|l| *l != "process").collect();
    let missing: Vec<String> = required
        .iter()
        .filter(|l| !tests.iter().any(|(t, _)| &&t.level == *l))
        .map(|l| (*l).clone())
        .collect();
    if tests.iter().any(|(_, s)| matches!(s, Status::Fail(_))) {
        return (RuleState::Fail, missing);
    }
    if tests.iter().any(|(_, s)| *s == Status::NotRun) {
        return (RuleState::NotRun, missing);
    }
    if tests.is_empty() {
        let s = if required.is_empty() {
            RuleState::Process
        } else {
            RuleState::Uncovered
        };
        return (s, missing);
    }
    if tests.iter().any(|(_, s)| matches!(s, Status::Pending(_))) {
        return (RuleState::Pending, missing);
    }
    if missing.is_empty() && !required.is_empty() {
        (RuleState::Pass, missing)
    } else {
        (RuleState::Partial, missing)
    }
}

/// The contract sections a rule's Source column cites: a section or sub-item gives its section
/// number; a section range (en dash or hyphen, not a sub-item range) gives every section in it.
pub fn formats_sections(source: &str) -> std::collections::BTreeSet<u32> {
    let mut out = std::collections::BTreeSet::new();
    let mut rest = source;
    while let Some(i) = rest.find("F:") {
        rest = &rest[i + "F:".len()..];
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        let Ok(first) = digits.parse::<u32>() else {
            continue;
        };
        out.insert(first);
        let after = &rest[digits.len()..];
        if let Some(r) = after.strip_prefix('–').or_else(|| after.strip_prefix('-')) {
            let end: String = r.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(last) = end.parse::<u32>() {
                if !r[end.len()..].starts_with('.') && last > first && last - first < 20 {
                    out.extend(first..=last);
                }
            }
        }
    }
    out
}

/// The contracts file's numbered sections: each `## N. Title` heading as N → Title.
pub fn formats_titles(formats_md: &str) -> std::collections::BTreeMap<u32, String> {
    formats_md
        .lines()
        .filter_map(|l| {
            let rest = l.strip_prefix("## ")?;
            let (n, title) = rest.split_once(". ")?;
            Some((n.trim().parse::<u32>().ok()?, title.trim().to_string()))
        })
        .collect()
}

#[cfg(test)]
mod formats_tests {
    use super::*;

    #[test]
    fn cited_formats_sections() {
        let s = |src: &str| formats_sections(src).into_iter().collect::<Vec<_>>();
        assert_eq!(s("F:61.4"), vec![61]);
        assert_eq!(s("F:56.1, F:61.6"), vec![56, 61]);
        assert_eq!(
            s("F:43.1–43.2, F:50.4"),
            vec![43, 50],
            "a sub-item range is one section"
        );
        assert_eq!(s("F:1–3, F:11–12"), vec![1, 2, 3, 11, 12], "section ranges");
        assert_eq!(s("S:Exchange keys, F:8, F:61.1"), vec![8, 61]);
        assert!(s("S:Rule books").is_empty());
    }

    #[test]
    fn formats_headings() {
        let t = formats_titles(
            "# Format sections\n## 1. Encodings\ntext\n## 42. Key intake: passphrases\n## Changelog\n",
        );
        assert_eq!(t.get(&1).map(String::as_str), Some("Encodings"));
        assert_eq!(
            t.get(&42).map(String::as_str),
            Some("Key intake: passphrases")
        );
        assert_eq!(t.len(), 2);
    }
}

#[cfg(test)]
mod state_tests {
    use super::*;

    fn rule(levels: &[&str]) -> Rule {
        Rule {
            id: "SPEC-X-1".into(),
            section: "X".into(),
            text: "t".into(),
            source: "s".into(),
            levels: levels.iter().map(|s| s.to_string()).collect(),
            owners: "o".into(),
        }
    }
    fn t(level: &str) -> TestRef {
        TestRef {
            binary: "b".into(),
            name: format!("t_{level}"),
            covers: vec![],
            ignored: true,
            line: 1,
            level: level.into(),
        }
    }

    #[test]
    fn a_rule_passes_only_when_every_listed_level_passes() {
        let r = rule(&["component", "stack"]);
        let (c, s) = (t("component"), t("stack"));
        assert_eq!(
            rule_state(&r, &[(&c, Status::Pass), (&s, Status::Pass)]).0,
            RuleState::Pass
        );
        assert_eq!(
            rule_state(&r, &[(&c, Status::Pass)]),
            (RuleState::Partial, vec!["stack".to_string()])
        );
        assert_eq!(
            rule_state(
                &r,
                &[(&c, Status::Pass), (&s, Status::Pending("box".into()))]
            )
            .0,
            RuleState::Pending
        );
        assert_eq!(
            rule_state(&r, &[(&c, Status::Pass), (&s, Status::Fail("x".into()))]).0,
            RuleState::Fail
        );
        assert_eq!(rule_state(&r, &[]).0, RuleState::Uncovered);
        // A contract-level test never satisfies a rule that lists only stack/component.
        let k = t("contract");
        assert_eq!(rule_state(&r, &[(&k, Status::Pass)]).0, RuleState::Partial);
        assert_eq!(rule_state(&rule(&["process"]), &[]).0, RuleState::Process);
        assert_eq!(
            rule_state(&rule(&["contract", "process"]), &[(&k, Status::Pass)]).0,
            RuleState::Pass
        );
    }
}
