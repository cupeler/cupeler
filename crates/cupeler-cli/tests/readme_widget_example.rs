//! Compiles, executes, and verifies byte-for-byte sync with the root
//! `README.md` `kube-rs` operator example.

mod readme_snippet {
    include!("fixtures/readme_widget_operator.rs");
}

#[test]
fn root_readme_widget_example_stays_in_sync() {
    // Keep `run_operator` referenced under `-D warnings` without suppressing
    // `dead_code` across the compiled snippet.
    let _ = readme_snippet::run_operator;

    let crate_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let readme = std::fs::read_to_string(crate_dir.join("../../README.md"))
        .expect("read workspace README.md");
    let fixture =
        std::fs::read_to_string(crate_dir.join("tests/fixtures/readme_widget_operator.rs"))
            .expect("read tests/fixtures/readme_widget_operator.rs");

    let start_marker = "```rust,ignore\n";
    let start = readme
        .find(start_marker)
        .expect("README.md must contain a ```rust,ignore fenced block")
        + start_marker.len();
    let rest = &readme[start..];
    let end = rest
        .find("\n```")
        .expect("README.md ```rust,ignore fenced block must be closed");
    let snippet = rest[..end].trim();

    assert!(
        !rest[end + "\n```".len()..].contains(start_marker),
        "README.md contains multiple ```rust,ignore blocks; update root_readme_widget_example_stays_in_sync"
    );
    assert_eq!(
        snippet,
        fixture.trim(),
        "README.md kube-rs operator snippet must match crates/cupeler-cli/tests/fixtures/readme_widget_operator.rs verbatim"
    );
}
