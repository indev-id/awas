//! The examples in the documentation must work.
#![expect(clippy::unwrap_used)]

use awas::config::Config;
use awas::rules::Rules;

fn blocks(text: &str) -> Vec<&str> {
    text.split("```yaml\n")
        .skip(1)
        .map(|b| b.split("```").next().unwrap())
        .collect()
}

#[test]
fn configuration_examples() {
    let mut checked = 0;
    let texts = [
        include_str!("../docs/configuration.md"),
        include_str!("../docs/deployment.md"),
        include_str!("../docs/docker-hub.md"),
        include_str!("../README.md"),
    ];
    for block in texts.into_iter().flat_map(blocks) {
        if block.starts_with("rules:") {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("a.yaml"), block).unwrap();
            let (_, failures) = Rules::load(Some(dir.path())).unwrap().test();
            assert!(failures.is_empty(), "{failures:?}");
        } else {
            Config::parse(block).unwrap();
        }
        checked += 1;
    }
    assert_eq!(checked, 16);
}

#[test]
fn changelog_counts_rules() {
    let count = Rules::load(None).unwrap().iter().count();
    assert!(include_str!("../CHANGELOG.md").contains(&format!("{count} rules")));
}
