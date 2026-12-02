# Project guidelines

- Keep identifying data out of Git, including usernames, computer names, local paths outside the repo, real network logs, and personal rules. Use synthetic examples.
- Write all Git-tracked content in English.
- Support system light and dark modes. Avoid excessive rounding.
- Support keyboard navigation, visible focus, screen readers, sufficient contrast, and text scaling. Convey status beyond color alone.
- Keep all comments and explanations brief.
- Run `scripts/lint.sh` before submitting changes. Use SwiftLint, SwiftFormat, Swift 6 strict concurrency, Clippy, rustfmt, cargo-machete, ast-grep, Lefthook, the privacy guard, and EditorConfig.
- Fix findings. Never bypass hooks, disable checks, or suppress diagnostics to pass lint.
