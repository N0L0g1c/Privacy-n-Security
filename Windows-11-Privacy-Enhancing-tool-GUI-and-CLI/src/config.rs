use std::fs;
use std::path::Path;

use crate::policies::{Action, Level};

const MAX_CONFIG_BYTES: u64 = 65_536;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiConfig {
    pub selected: [bool; 11],
    pub level: Level,
    pub dry_run: bool,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            selected: [false; 11],
            level: Level::Custom,
            dry_run: false,
        }
    }
}

impl UiConfig {
    pub fn apply_preset(&mut self, level: Level) {
        self.level = level;
        if level == Level::Custom {
            return;
        }
        self.selected = [false; 11];
        for action in level.preset_actions() {
            self.selected[action.index()] = true;
        }
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn selected_actions(&self) -> Vec<Action> {
        Action::ALL
            .iter()
            .copied()
            .filter(|a| self.selected[a.index()])
            .collect()
    }

    pub fn to_json(&self) -> String {
        let mut out = String::from("{\n  \"privacy\": {\n");
        for (idx, action) in Action::ALL.iter().enumerate() {
            let comma = if idx + 1 < Action::ALL.len() { "," } else { "" };
            out.push_str(&format!(
                "    \"{}\": {}{}\n",
                action.config_key(),
                self.selected[action.index()],
                comma
            ));
        }
        out.push_str("  },\n");
        out.push_str(&format!("  \"level\": \"{}\",\n", self.level.as_str()));
        out.push_str(&format!("  \"dry_run\": {}\n", self.dry_run));
        out.push_str("}\n");
        out
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn to_backup_json(&self, iso_timestamp: &str, score: u8) -> String {
        let mut out = String::from("{\n");
        out.push_str(&format!(
            "  \"timestamp\": \"{}\",\n",
            json_escape(iso_timestamp)
        ));
        out.push_str("  \"privacy_settings\": {\n");
        for (idx, action) in Action::ALL.iter().enumerate() {
            let comma = if idx + 1 < Action::ALL.len() { "," } else { "" };
            out.push_str(&format!(
                "    \"{}\": {}{}\n",
                json_escape(action.label()),
                self.selected[action.index()],
                comma
            ));
        }
        out.push_str("  },\n");
        out.push_str(&format!("  \"level\": \"{}\",\n", self.level.as_str()));
        out.push_str(&format!("  \"dry_run\": {},\n", self.dry_run));
        out.push_str(&format!("  \"privacy_score\": {}\n", score));
        out.push_str("}\n");
        out
    }

    pub fn from_json(input: &str) -> Result<Self, String> {
        if input.len() as u64 > MAX_CONFIG_BYTES {
            return Err("Configuration file exceeds maximum allowed size".to_string());
        }
        let trimmed = input.trim();
        if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
            return Err("Invalid JSON object".to_string());
        }

        let mut cfg = UiConfig::default();
        let bytes = trimmed.as_bytes();
        let mut i = 0;

        while i < bytes.len() {
            if bytes[i] == b'"' {
                let (key, next_i) = parse_json_string(trimmed, i)?;
                i = skip_ws(bytes, next_i);
                if i < bytes.len() && bytes[i] == b':' {
                    i = skip_ws(bytes, i + 1);
                    if i >= bytes.len() {
                        break;
                    }
                    if bytes[i] == b'"' {
                        let (val, after) = parse_json_string(trimmed, i)?;
                        if key == "level" {
                            if let Some(lv) = Level::from_str(&val) {
                                cfg.level = lv;
                            }
                        }
                        i = after;
                        continue;
                    }
                    if trimmed[i..].starts_with("true") {
                        apply_bool_field(&mut cfg, &key, true);
                        i += 4;
                        continue;
                    }
                    if trimmed[i..].starts_with("false") {
                        apply_bool_field(&mut cfg, &key, false);
                        i += 5;
                        continue;
                    }
                }
            } else {
                i += 1;
            }
        }

        Ok(cfg)
    }
}

fn apply_bool_field(cfg: &mut UiConfig, key: &str, value: bool) {
    if key == "dry_run" {
        cfg.dry_run = value;
        return;
    }
    for action in Action::ALL {
        if key == action.config_key() || key == action.label() {
            cfg.selected[action.index()] = value;
            return;
        }
    }
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn parse_json_string(s: &str, start: usize) -> Result<(String, usize), String> {
    let bytes = s.as_bytes();
    if bytes.get(start) != Some(&b'"') {
        return Err("Expected JSON string".to_string());
    }
    let mut out = String::new();
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => return Ok((out, i + 1)),
            b'\\' => {
                i += 1;
                if i >= bytes.len() {
                    return Err("Unterminated JSON escape".to_string());
                }
                match bytes[i] {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    _ => out.push(bytes[i] as char),
                }
                i += 1;
            }
            _ => {
                let ch = s[i..].chars().next().ok_or("Invalid UTF-8")?;
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    Err("Unterminated JSON string".to_string())
}

#[cfg_attr(not(windows), allow(dead_code))]
pub fn load_ui_config(path: &Path) -> Result<UiConfig, String> {
    let meta = fs::metadata(path).map_err(|e| e.to_string())?;
    if meta.len() > MAX_CONFIG_BYTES {
        return Err("File too large to load safely".to_string());
    }
    let content = fs::read_to_string(path).map_err(|e| e.to_string())?;
    UiConfig::from_json(&content)
}

#[cfg_attr(not(windows), allow(dead_code))]
pub fn save_text_file(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(path, content).map_err(|e| e.to_string())
}

pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c => out.push(c),
        }
    }
    out
}

pub fn validate_log_token(token: &str) -> bool {
    token.len() == 32 && token.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_ui_config_json() {
        let mut cfg = UiConfig::default();
        cfg.apply_preset(Level::Recommended);
        cfg.dry_run = true;

        let json = cfg.to_json();
        let parsed = UiConfig::from_json(&json).expect("should parse");
        assert_eq!(parsed, cfg);
    }

    #[test]
    fn parses_legacy_backup_format_with_labels() {
        let legacy = r#"{
  "timestamp": "2026-08-20T12:00:00",
  "privacy_settings": {
    "Telemetry & Data Collection": true,
    "Location Services": true,
    "Windows Hello": false
  },
  "level": "conservative",
  "dry_run": false,
  "privacy_score": 54
}"#;
        let parsed = UiConfig::from_json(legacy).expect("should parse legacy backup");
        assert!(parsed.selected[Action::Telemetry.index()]);
        assert!(parsed.selected[Action::Location.index()]);
        assert!(!parsed.selected[Action::WindowsHello.index()]);
        assert_eq!(parsed.level, Level::Conservative);
    }

    #[test]
    fn escapes_json_and_html_safely() {
        assert_eq!(json_escape("a\"b\\c\n"), "a\\\"b\\\\c\\n");
        assert_eq!(
            html_escape("<script>\"&'</script>"),
            "&lt;script&gt;&quot;&amp;&#x27;&lt;/script&gt;"
        );
    }

    #[test]
    fn validates_log_token_strictly() {
        assert!(validate_log_token("0123456789abcdef0123456789abcdef"));
        assert!(!validate_log_token("../evil"));
        assert!(!validate_log_token("0123456789abcdef"));
        assert!(!validate_log_token("0123456789abcdef0123456789abcdeg"));
    }
}
