//! Text layout of the viewer: matches, colors, and wrapped lines.
use super::format::Token;
use crate::ui::theme;
use eframe::egui;

/// More matches than this are not highlighted, to keep the view responsive.
const MAX_MATCHES: usize = 10_000;

/// Byte ranges of `query` in `content`, ignoring ASCII case.
pub(super) fn find(content: &str, query: &str) -> Vec<std::ops::Range<usize>> {
    if query.is_empty() {
        return Vec::new();
    }
    // ASCII lowercasing keeps byte offsets, so ranges stay on character boundaries.
    let haystack = content.to_ascii_lowercase();
    let needle = query.to_ascii_lowercase();
    haystack
        .match_indices(&needle)
        .take(MAX_MATCHES)
        .map(|(start, found)| start..start + found.len())
        .collect()
}

/// Colors tokens and marks matches; the current match is marked more strongly.
pub(super) fn highlight(
    ui: &egui::Ui,
    content: &str,
    segments: &[(std::ops::Range<usize>, Token)],
    matches: &[std::ops::Range<usize>],
    current: usize,
    font: &egui::FontId,
) -> egui::text::LayoutJob {
    let colors = theme::palette(ui);
    let color = |token: Token| match token {
        Token::Key if ui.visuals().dark_mode => colors.series[1],
        Token::Key => egui::Color32::from_rgb(25, 83, 153),
        Token::String => colors.good,
        Token::Number => colors.series[3],
        Token::Literal => colors.critical,
        Token::Punctuation => colors.text,
    };
    // Spans that cover the whole text, in order.
    let mut spans = Vec::new();
    let mut end = 0;
    for (range, token) in segments
        .iter()
        .filter(|(range, _)| range.end <= content.len())
    {
        if range.start > end {
            spans.push((end..range.start, colors.text));
        }
        spans.push((range.clone(), color(*token)));
        end = range.end;
    }
    spans.push((end..content.len(), colors.text));

    let mut cuts: Vec<usize> = spans
        .iter()
        .map(|(range, _)| range.start)
        .chain(matches.iter().flat_map(|found| [found.start, found.end]))
        .chain([0, content.len()])
        .collect();
    cuts.sort_unstable();
    cuts.dedup();
    let mut job = egui::text::LayoutJob::default();
    let (mut span, mut found) = (0, 0);
    for pair in cuts.windows(2) {
        let (start, stop) = (pair[0], pair[1]);
        while spans[span].0.end <= start && span + 1 < spans.len() {
            span += 1;
        }
        while found < matches.len() && matches[found].end <= start {
            found += 1;
        }
        let background = match matches.get(found) {
            Some(range) if range.start <= start && found == current => {
                colors.warning.gamma_multiply(0.7)
            }
            Some(range) if range.start <= start => colors.warning.gamma_multiply(0.3),
            _ => egui::Color32::TRANSPARENT,
        };
        job.append(
            &content[start..stop],
            0.0,
            egui::text::TextFormat {
                font_id: font.clone(),
                color: spans[span].1,
                background,
                ..Default::default()
            },
        );
    }
    job
}

/// Makes a line's wrapped continuation rows start at its indentation, as code editors do,
/// rather than at the left edge. Sections are split at line breaks so each carries its line's indent.
pub(super) fn hanging_indent(job: &mut egui::text::LayoutJob, space: f32, width: f32) {
    let text = job.text.as_str();
    let indent_at = |line_start: usize| {
        let columns: usize = text[line_start..]
            .chars()
            .take_while(|c| *c == ' ' || *c == '\t')
            .map(|c| if c == '\t' { 4 } else { 1 })
            .sum();
        // Deep nesting still leaves at least half the width for text.
        (columns as f32 * space).min(width / 2.0)
    };
    let mut sections = Vec::with_capacity(job.sections.len());
    for section in std::mem::take(&mut job.sections) {
        let (first, last) = (section.byte_range.start.0, section.byte_range.end.0);
        let mut start = first;
        loop {
            let line_start = text[..start].rfind('\n').map_or(0, |at| at + 1);
            let end = text[start..last]
                .find('\n')
                .map_or(last, |at| start + at + 1);
            sections.push(egui::text::LayoutSection {
                leading_space: if start == first {
                    section.leading_space
                } else {
                    0.0
                },
                byte_range: egui::text::ByteIndex(start)..egui::text::ByteIndex(end),
                wrap_indent: indent_at(line_start),
                format: section.format.clone(),
            });
            if end >= last {
                break;
            }
            start = end;
        }
    }
    job.sections = sections;
}

/// Where each source line starts on screen, with its number. Wrapped continuation rows get none.
pub(super) fn line_rows(output: &egui::text_edit::TextEditOutput) -> Vec<(f32, usize)> {
    let mut rows = Vec::new();
    let mut line = 1usize;
    let mut starts_line = true;
    for row in &output.galley.rows {
        if starts_line {
            rows.push((output.galley_pos.y + row.pos.y, line));
        }
        starts_line = row.ends_with_newline;
        if starts_line {
            line += 1;
        }
    }
    rows
}
