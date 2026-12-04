//! Quick connect uses the same ranking as the web palette's cmdk default filter.
//
// Adapted from cmdk (https://github.com/pacocoursey/cmdk).
// MIT License
// Copyright (c) 2022 Paco Coursey
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

const SKIPPED: f64 = 0.999;
const CASE_MISMATCH: f64 = 0.9999;
const TRANSPOSITION: f64 = 0.1;

fn space_or_hyphen(unit: u16) -> bool {
    matches!(unit, 0x09..=0x0d | 0x20 | 0x2d | 0xa0 | 0x1680 | 0x2000..=0x200a
        | 0x2028 | 0x2029 | 0x202f | 0x205f | 0x3000 | 0xfeff)
}

fn separator(unit: u16) -> bool {
    u8::try_from(unit).is_ok_and(|byte| b"\\/_+.#\"@[({&".contains(&byte))
}

fn normalized(text: &str) -> Vec<u16> {
    text.to_lowercase()
        .encode_utf16()
        .map(|unit| {
            if space_or_hyphen(unit) {
                u16::from(b' ')
            } else {
                unit
            }
        })
        .collect()
}

/// A nonzero score means the palette displays this row. The original case and
/// boundaries still influence its rank after matching against normalized text.
pub(super) fn command_score(text: &str, query: &str) -> f64 {
    let raw_text: Vec<u16> = text.encode_utf16().collect();
    let raw_query: Vec<u16> = query.encode_utf16().collect();
    let text = normalized(text);
    let query = normalized(query);
    let len = text.len();
    if raw_query.len() > 2 * len {
        return 0.0;
    }

    // Each row starts the match at a given offset in the item's text. Keep the
    // next two query rows so a transposition can consume two units at once.
    let mut next: Vec<f64> = (0..=len)
        .map(|offset| if offset == raw_text.len() { 1.0 } else { 0.99 })
        .collect();
    let mut after_next = vec![0.0; len + 1];
    let mut current = vec![0.0_f64; len + 1];
    for (index, &unit) in query[..raw_query.len()].iter().enumerate().rev() {
        current.fill(0.0);
        for (at, _) in text
            .iter()
            .enumerate()
            .filter(|(_, candidate)| **candidate == unit)
        {
            let previous_raw = at
                .checked_sub(1)
                .and_then(|i| raw_text.get(i))
                .copied()
                .unwrap_or_default();
            let previous_unit = at.checked_sub(1).map(|i| text[i]);
            let following = query.get(index + 1).copied();
            let case = if raw_text.get(at) == raw_query.get(index) {
                1.0
            } else {
                CASE_MISMATCH
            };
            let (boundary, count): (f64, fn(u16) -> bool) = if space_or_hyphen(previous_raw) {
                (0.9, space_or_hyphen)
            } else if separator(previous_raw) {
                (0.8, separator)
            } else {
                (0.17, always)
            };
            let mut skipped = 0;
            for offset in (0..=at).rev() {
                let mut score = next[at + 1];
                if offset != at {
                    score *= boundary;
                    if offset != 0 {
                        score *= SKIPPED.powi(skipped);
                    }
                }
                score *= case;
                if following.is_some()
                    && (score < TRANSPOSITION && previous_unit == following
                        || following == Some(unit) && previous_unit != Some(unit))
                {
                    score = score.max(after_next[at + 1] * TRANSPOSITION);
                }
                current[offset] = current[offset].max(score);
                if offset > 0
                    && (offset < at || boundary == 0.17)
                    && count(raw_text.get(offset - 1).copied().unwrap_or_default())
                {
                    skipped += 1;
                }
            }
        }
        std::mem::swap(&mut next, &mut after_next);
        std::mem::swap(&mut next, &mut current);
    }
    next[0]
}

fn always(_: u16) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::command_score;

    #[test]
    fn ranks_boundary_and_exact_matches_above_fuzzy_matches() {
        assert!(command_score("web-1", "wb1") > 0.0);
        assert!(command_score("www-backup", "wb") > command_score("web-1", "wb"));
        assert!(command_score("web-1", "web-1") > command_score("web-10", "web-1"));
        assert!(command_score("Web", "Web") > command_score("web", "Web"));
    }

    #[test]
    fn matches_transposed_letters_and_normalizes_spaces_and_hyphens() {
        assert!(command_score("web-1", "web 1") > 0.99);
        assert!(command_score("web-1", "wbe") > 0.0);
        assert_eq!(command_score("web-1", "staging"), 0.0);
    }
}
