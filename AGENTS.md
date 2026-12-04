# Project guidelines

- Keep identifying data out of Git, including usernames, computer names, local paths outside the repo, real network logs, and personal rules. Use synthetic examples.
- Agents who edit and commit must add a `Co-authored-by` trailer with their no-reply address.
- Write all Git-tracked content in English.
- Design UI around user workflows, with clear actions, feedback, and error recovery.
- Minimize layout shifts by reserving space for transient UI such as warnings and loading indicators.
- Localize user-facing text and formats, and allow room for translations.
- Support system light and dark modes. Avoid excessive rounding.
- Support keyboard navigation, visible focus, screen readers, sufficient contrast, and text scaling. Convey status beyond color alone.
- Keep all comments and explanations brief.
- Use Mermaid for diagrams.
- Run `scripts/lint.sh` before submitting changes. Use SwiftLint, SwiftFormat, Swift 6 strict concurrency, Clippy, rustfmt, cargo-machete, ast-grep, Lefthook, the privacy guard, and EditorConfig.
- Fix findings. Never bypass hooks, disable checks, or suppress diagnostics to pass lint.
