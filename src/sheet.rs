//! Reads the mechanics sheet at startup and hands out the values the app needs,
//! so the numbers in the sheet are the numbers the app runs on rather than
//! copies of them.
//!
//! The sheet is embedded in the program, so there is no file to lose. The
//! reader is deliberately simple: it walks the sheet's `values` array one entry
//! per line and picks out `name`, `group` and `value`. That is enough for the
//! shape the sheet is written in, and it keeps the program free of a JSON
//! dependency. A line it cannot read is skipped and counted, never guessed at.

/// The sheet itself, embedded at build time.
pub const SHEET: &str = include_str!("../mechanics.json");

/// One entry of the sheet.
pub struct Entry {
    pub name: String,
    pub group: String,
    /// The value as written, without quotes for text.
    pub value: String,
}

/// Every entry that could be read, plus how many lines were skipped.
pub struct Sheet {
    pub entries: Vec<Entry>,
    pub skipped: usize,
}

impl Sheet {
    /// Find the first entry with this name and group.
    pub fn get(&self, group: &str, name: &str) -> Option<&Entry> {
        self.entries
            .iter()
            .find(|e| e.group == group && e.name == name)
    }

    /// A number, or the fallback when the entry is missing or not a number.
    pub fn number(&self, group: &str, name: &str, fallback: f64) -> f64 {
        self.get(group, name)
            .and_then(|e| e.value.parse::<f64>().ok())
            .unwrap_or(fallback)
    }

    /// A whole number, or the fallback.
    pub fn whole(&self, group: &str, name: &str, fallback: u32) -> u32 {
        self.number(group, name, fallback as f64).round() as u32
    }

    /// Text, or the fallback when the entry is missing.
    pub fn text<'a>(&'a self, group: &str, name: &str, fallback: &'a str) -> &'a str {
        match self.get(group, name) {
            Some(e) => e.value.as_str(),
            None => fallback,
        }
    }

    /// A true/false value, or the fallback.
    pub fn flag(&self, group: &str, name: &str, fallback: bool) -> bool {
        match self.get(group, name) {
            Some(e) if e.value == "true" => true,
            Some(e) if e.value == "false" => false,
            _ => fallback,
        }
    }

    /// How many entries carry this group.
    pub fn count_in(&self, group: &str) -> usize {
        self.entries.iter().filter(|e| e.group == group).count()
    }

    /// The distinct group names, in the order they appear.
    pub fn groups(&self) -> Vec<&str> {
        let mut out: Vec<&str> = Vec::new();
        for e in &self.entries {
            if !out.contains(&e.group.as_str()) {
                out.push(e.group.as_str());
            }
        }
        out
    }
}

/// Read the embedded sheet.
pub fn load() -> Sheet {
    let mut entries = Vec::new();
    let mut skipped = 0usize;

    // Each entry sits on one line, between the "name" and the "value" keys.
    for line in SHEET.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') || !trimmed.contains("\"name\"") {
            continue;
        }
        let name = field(trimmed, "name");
        let group = field(trimmed, "group");
        let value = field(trimmed, "value");
        match (name, group, value) {
            (Some(n), Some(g), Some(v)) => entries.push(Entry {
                name: n,
                group: g,
                value: v,
            }),
            _ => skipped += 1,
        }
    }

    Sheet { entries, skipped }
}

/// Pull `"key": "text"` or `"key": 12` out of one line.
fn field(line: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":");
    let start = line.find(&needle)? + needle.len();
    let rest = line[start..].trim_start();

    if let Some(stripped) = rest.strip_prefix('"') {
        // Text: read to the closing quote, honouring backslash escapes.
        let mut out = String::new();
        let mut chars = stripped.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => out.push(other),
                    None => break,
                },
                '"' => break,
                other => out.push(other),
            }
        }
        Some(out)
    } else {
        // A number or true/false: read to the comma that ends the pair.
        let end = rest.find(',').unwrap_or(rest.len());
        Some(rest[..end].trim().trim_end_matches('}').trim().to_string())
    }
}

/// A quick self-check of the embedded sheet, so a broken sheet is visible
/// rather than silent. Returns (entries, skipped, groups).
pub fn summary() -> (usize, usize, usize) {
    let s = load();
    (s.entries.len(), s.skipped, s.groups().len())
}

/// Compare the sheet against the values this program actually runs on, so a
/// sheet that has drifted from the code is visible rather than silent.
/// Returns (what was compared, the sheet's value, the code's value, agrees).
pub fn cross_check(sheet: &Sheet) -> Vec<(&'static str, String, String, bool)> {
    use crate::levels::Level;
    use crate::onion::{Circuit, HopKind};

    let mut out = Vec::new();

    // Route shape: build one and count what actually came out.
    let c = Circuit::build("example.onion", true);
    let guard = c.hops.iter().filter(|h| h.kind == HopKind::Guard).count();
    let middles = c.hops.iter().filter(|h| h.kind == HopKind::Middle).count();
    let has_exit = c.hops.iter().any(|h| h.kind == HopKind::Exit);

    let want_guard = sheet.whole("circuit", "guard hops", 1) as usize;
    out.push((
        "guard relays in a route",
        want_guard.to_string(),
        guard.to_string(),
        want_guard == guard,
    ));

    let want_middles = sheet.whole("circuit", "middle hops", 3) as usize;
    out.push((
        "middle relays in a route",
        want_middles.to_string(),
        middles.to_string(),
        want_middles == middles,
    ));

    let onion_uses_exit = sheet.flag("circuit", "onion services use an exit relay", false);
    out.push((
        "an onion route carries an exit relay",
        onion_uses_exit.to_string(),
        has_exit.to_string(),
        onion_uses_exit == has_exit,
    ));

    // Slider values against the levels the program restores them as. The
    // level's name goes into the label, so a failure says which level.
    for level in Level::CHOOSABLE {
        if let Some(e) = sheet.get("security level slider", level.name()) {
            if let Ok(v) = e.value.parse::<f64>() {
                let sheet_value = v.round() as i32;
                let code_value = level.slider_value().unwrap_or(-1);
                let label: &'static str = match level {
                    Level::Standard => "Standard's stored slider value matches the code",
                    Level::Safer => "Safer's stored slider value matches the code",
                    Level::Safest => "Safest's stored slider value matches the code",
                    // Custom has no stored slider value, so it is never in
                    // CHOOSABLE and this arm is not reached.
                    Level::Custom => "a level's stored slider value matches the code",
                };
                out.push((
                    label,
                    sheet_value.to_string(),
                    code_value.to_string(),
                    sheet_value == code_value,
                ));
            }
        }
    }

    // The retired value the sheet says migrates, and where it lands.
    if let Some(e) = sheet.get("security level", "stored value 3 maps to") {
        if let Ok(v) = e.value.parse::<f64>() {
            let sheet_value = v.round() as i32;
            let code_value = Level::from_slider(3).slider_value().unwrap_or(-1);
            out.push((
                "the retired stored value 3 lands on the right level",
                sheet_value.to_string(),
                code_value.to_string(),
                sheet_value == code_value,
            ));
        }
    }

    // The setting the sheet names as the one that silences the mirror offer,
    // against the one the code switches off. The sheet records that setting's
    // name and the value it is given, so both halves are checked.
    let named_in_sheet = sheet.get("onion", crate::app::MIRROR_OFFER_PREF).is_some();
    out.push((
        "the mirror offer's off switch is named in the sheet",
        named_in_sheet.to_string(),
        "true".to_string(),
        named_in_sheet,
    ));

    let sheet_says_off = sheet
        .get("onion", crate::app::MIRROR_OFFER_PREF)
        .map(|e| e.value.as_str());
    out.push((
        "the mirror offer's off switch is set off",
        sheet_says_off.unwrap_or("(absent)").to_string(),
        "false".to_string(),
        sheet_says_off == Some("false"),
    ));

    // And the companion entry saying how often the offer appears, which is the
    // thing that makes the off switch matter.
    let freq = sheet.text("onion", "mirror offer frequency", "");
    let once_ever = freq.contains("whole lifetime");
    out.push((
        "the mirror offer appears only once ever",
        once_ever.to_string(),
        "true".to_string(),
        once_ever,
    ));
    // The preferences bound to the slider: the sheet lists them once per
    // level, the code holds one table of nine with all three levels in each
    // row. Compare the two counts, and the value each name has per level.
    let code_prefs = crate::levels::CONTROLLED_PREFS.len();
    let sheet_names: std::collections::BTreeSet<&str> = sheet
        .entries
        .iter()
        .filter(|e| e.group.starts_with("controlled preference"))
        .map(|e| e.name.as_str())
        .collect();
    out.push((
        "controlled settings known, counted two ways",
        sheet_names.len().to_string(),
        code_prefs.to_string(),
        sheet_names.len() == code_prefs,
    ));

    // Each setting's value at each level, checked name by name. Both the
    // setting and the level go into the label, so a failure names the pair
    // that disagrees rather than repeating one generic line 27 times.
    for p in crate::levels::CONTROLLED_PREFS {
        for (level, want) in [
            (Level::Safest, p.values[0]),
            (Level::Safer, p.values[1]),
            (Level::Standard, p.values[2]),
        ] {
            let group = format!("controlled preference {}", level.tag());
            let from_sheet = sheet.flag(&group, p.name, !want);
            out.push((
                "a controlled setting has the value the code applies",
                format!("{} @ {} = {}", p.name, level.name(), from_sheet),
                format!("{} @ {} = {}", p.name, level.name(), want),
                from_sheet == want,
            ));
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_embedded_sheet() {
        let s = load();
        assert!(s.entries.len() > 200, "expected the full sheet");
        assert_eq!(s.skipped, 0, "every entry should parse");
        assert_eq!(s.whole("rebuild", "window width", 0), 1380);
        assert_eq!(s.whole("circuit", "middle hops", 0), 3);
        assert_eq!(s.text("onion", "alias rule target suffix", "?"), ".tor.onion");
    }

    /// Names every comparison, in order, so the last one can be read off
    /// without opening the window (run with `-- --nocapture`).
    #[test]
    fn lists_the_comparisons_in_order() {
        let s = load();
        let checks = cross_check(&s);
        println!("{} comparisons:", checks.len());
        for (i, (what, from_sheet, from_code, ok)) in checks.iter().enumerate() {
            println!(
                "  {}. {what} — sheet {from_sheet}, program {from_code} [{}]",
                i + 1,
                if *ok { "agrees" } else { "DIFFERS" }
            );
        }
        if let Some((what, from_sheet, from_code, _)) = checks.last() {
            println!("LAST: {what} — sheet {from_sheet}, program {from_code}");
        }
    }

    /// The sheet and the program's own behaviour must agree. This is the same
    /// check the Mechanics pane shows, run as a test so a drifting sheet fails
    /// the build instead of quietly misleading.
    #[test]
    fn sheet_agrees_with_the_program() {
        let s = load();
        let checks = cross_check(&s);
        assert!(!checks.is_empty(), "expected something to check");
        let bad: Vec<_> = checks
            .iter()
            .filter(|(_, _, _, ok)| !ok)
            .map(|(what, a, b, _)| format!("{what}: sheet {a}, program {b}"))
            .collect();
        assert!(bad.is_empty(), "sheet and program disagree: {bad:#?}");
    }
}
