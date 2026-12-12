//! Shared render vectors (caphub-aws-infra `infra/test/vectors/render-vectors.json`, read in place from this repo):
//! the TypeScript renderer that deploys the templates and box-awsrules' `policy::render` must agree.
//!
//! - `ok` vectors: `render(template, vars)` normalizes to the same document as `expected` (the raw TS render).
//! - refusal vectors (`error`): `render` must refuse. The message text is TS's and isn't compared. Both renderers
//!   refuse the same inputs, an unused value included (FORMATS §43 item 2), so no vector is limited to one side: a
//!   vector marked `ts_only` fails this test.
//!
//! The file is append-only on aws-infra's side (a changed template gets a new `<file>#<n>` vector). The exact
//! numbers of ok and refusal vectors are pinned below, so an added, dropped or truncated vector fails here until the
//! counts are updated with it.

use box_awsrules::policy::{normalize, render, Vars};
use serde_json::Value;

const VECTORS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../infra/test/vectors/render-vectors.json"
));

fn vars(v: &Value) -> Vars {
    let mut out = Vars::default();
    for (k, val) in v.as_object().expect("vars is an object") {
        out = match val {
            Value::String(s) => out.one(k, s.clone()),
            Value::Array(a) => out.many(
                k,
                a.iter()
                    .map(|x| x.as_str().expect("list values are strings").to_string())
                    .collect(),
            ),
            other => panic!("var {k}: unsupported value {other}"),
        };
    }
    out
}

#[test]
fn ts_and_rust_renderers_agree() {
    let doc: Value = serde_json::from_str(VECTORS).unwrap();
    assert_eq!(doc["v"], 1, "vector format version");
    let vectors = doc["vectors"].as_array().unwrap();
    let (mut ok, mut refused) = (0, 0);
    for v in vectors {
        let name = v["name"].as_str().unwrap();
        assert!(
            v.get("ts_only").is_none(),
            "{name}: a vector limited to one renderer"
        );
        let template = serde_json::to_string(&v["template"]).unwrap();
        let vs = vars(&v["vars"]);
        if v.get("error").is_some() {
            assert!(render(&template, &vs).is_err(), "{name}: must be refused");
            refused += 1;
        } else {
            let got = render(&template, &vs).unwrap_or_else(|e| panic!("{name}: {e}"));
            let got = normalize(&got).unwrap_or_else(|e| panic!("{name}: normalize ours: {e}"));
            let want = normalize(&v["expected"])
                .unwrap_or_else(|e| panic!("{name}: normalize expected: {e}"));
            assert_eq!(got, want, "{name}");
            ok += 1;
        }
    }
    // Exactly the vectors in the file: 21 renders and 7 refusals.
    assert_eq!((ok, refused), (21, 7), "ok and refused vector counts");
    assert_eq!(vectors.len(), ok + refused);
}
