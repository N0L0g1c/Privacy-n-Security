use std::fs;
use std::path::Path;

use crate::policies::{Action, Hive, Level};

const MAX_CONFIG_BYTES: u64 = 65_536;
const MAX_BACKUP_BYTES: u64 = 262_144;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiConfig {
    pub selected: [bool; Action::COUNT],
    pub level: Level,
    pub dry_run: bool,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            selected: [false; Action::COUNT],
            level: Level::Custom,
            dry_run: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupEntry {
    pub hive: Hive,
    pub path: String,
    pub name: String,
    pub previous: Option<u32>,
}

impl UiConfig {
    pub fn apply_preset(&mut self, level: Level) {
        self.level = level;
        if level == Level::Custom {
            return;
        }
        self.selected = [false; Action::COUNT];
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

pub fn parse_registry_backup_json(input: &str) -> Result<Vec<BackupEntry>, String> {
    if input.len() as u64 > MAX_BACKUP_BYTES {
        return Err("Backup file exceeds maximum allowed size".to_string());
    }
    let Some(changes_pos) = input.find("\"changes\"") else {
        return Err("Backup JSON does not contain a changes array".to_string());
    };
    let rest = &input[changes_pos..];
    let Some(arr_start) = rest.find('[') else {
        return Err("Malformed changes array in backup JSON".to_string());
    };

    let slice = &rest[arr_start + 1..];
    let bytes = slice.as_bytes();
    let mut entries = Vec::new();
    let mut i = 0;

    while i < bytes.len() {
        i = skip_ws(bytes, i);
        if i >= bytes.len() || bytes[i] == b']' {
            break;
        }
        if bytes[i] == b'{' {
            let obj_start = i + 1;
            let mut depth = 1usize;
            let mut in_str = false;
            let mut esc = false;
            let mut j = obj_start;
            while j < bytes.len() && depth > 0 {
                let b = bytes[j];
                if in_str {
                    if esc {
                        esc = false;
                    } else if b == b'\\' {
                        esc = true;
                    } else if b == b'"' {
                        in_str = false;
                    }
                } else if b == b'"' {
                    in_str = true;
                } else if b == b'{' {
                    depth += 1;
                } else if b == b'}' {
                    depth -= 1;
                }
                j += 1;
            }
            if depth != 0 {
                return Err("Unterminated entry object in backup JSON".to_string());
            }
            let obj_str = &slice[obj_start..j - 1];
            if let Some(entry) = parse_backup_object(obj_str)? {
                entries.push(entry);
            }
            i = j;
        } else {
            i += 1;
        }
    }

    Ok(entries)
}

fn parse_backup_object(obj: &str) -> Result<Option<BackupEntry>, String> {
    let bytes = obj.as_bytes();
    let mut i = 0;
    let mut raw_path: Option<String> = None;
    let mut name: Option<String> = None;
    let mut previous: Option<Option<u32>> = None;

    while i < bytes.len() {
        if bytes[i] == b'"' {
            let (key, next_i) = parse_json_string(obj, i)?;
            i = skip_ws(bytes, next_i);
            if i < bytes.len() && bytes[i] == b':' {
                i = skip_ws(bytes, i + 1);
                if i >= bytes.len() {
                    break;
                }
                if bytes[i] == b'"' {
                    let (val, after) = parse_json_string(obj, i)?;
                    if key.eq_ignore_ascii_case("Path") {
                        raw_path = Some(val);
                    } else if key.eq_ignore_ascii_case("Name") {
                        name = Some(val);
                    }
                    i = after;
                    continue;
                }
                if obj[i..].starts_with("null") {
                    if key.eq_ignore_ascii_case("Previous") {
                        previous = Some(None);
                    }
                    i += 4;
                    continue;
                }
                if bytes[i].is_ascii_digit() {
                    let num_start = i;
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                    if key.eq_ignore_ascii_case("Previous") {
                        let parsed = obj[num_start..i]
                            .parse::<u32>()
                            .map_err(|_| "Invalid DWORD value in backup JSON".to_string())?;
                        previous = Some(Some(parsed));
                    }
                    continue;
                }
            }
        } else {
            i += 1;
        }
    }

    let (Some(full_path), Some(val_name), Some(prev)) = (raw_path, name, previous) else {
        return Ok(None);
    };
    let Some((hive, sub_path)) = Hive::parse_prefixed(&full_path) else {
        return Ok(None);
    };
    Ok(Some(BackupEntry {
        hive,
        path: sub_path.to_string(),
        name: val_name,
        previous: prev,
    }))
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

fn read_regular_file_capped(path: &Path, max_bytes: u64) -> Result<String, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !meta.file_type().is_file() {
        return Err("Refusing to read non-regular file or symlink".to_string());
    }
    if meta.len() > max_bytes {
        return Err("File too large to load safely".to_string());
    }
    fs::read_to_string(path).map_err(|e| e.to_string())
}

#[cfg_attr(not(windows), allow(dead_code))]
pub fn load_ui_config(path: &Path) -> Result<UiConfig, String> {
    let content = read_regular_file_capped(path, MAX_CONFIG_BYTES)?;
    UiConfig::from_json(&content)
}

pub fn load_registry_backup(path: &Path) -> Result<Vec<BackupEntry>, String> {
    let content = read_regular_file_capped(path, MAX_BACKUP_BYTES)?;
    parse_registry_backup_json(&content)
}

#[cfg_attr(not(windows), allow(dead_code))]
pub fn save_text_file(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if !meta.file_type().is_file() {
            return Err("Refusing to overwrite symlink or non-regular file".to_string());
        }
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

pub fn validate_backup_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.ends_with(".json")
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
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
    "Copilot & Windows AI": true,
    "Location Services": true,
    "Windows Hello": false
  },
  "level": "conservative",
  "dry_run": false,
  "privacy_score": 54
}"#;
        let parsed = UiConfig::from_json(legacy).expect("should parse legacy backup");
        assert!(parsed.selected[Action::Telemetry.index()]);
        assert!(parsed.selected[Action::AiCopilot.index()]);
        assert!(parsed.selected[Action::Location.index()]);
        assert!(!parsed.selected[Action::WindowsHello.index()]);
        assert_eq!(parsed.level, Level::Conservative);
    }

    #[test]
    fn parses_registry_backup_entries() {
        let json = r#"{
  "version": "2.1.0",
  "changes": [
    {"Path": "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection", "Name": "AllowTelemetry", "Previous": 3, "New": 0, "Type": "DWord"},
    {"Path": "HKCU:\\Software\\Policies\\Microsoft\\Windows\\WindowsCopilot", "Name": "TurnOffWindowsCopilot", "Previous": null, "New": 1, "Type": "DWord"}
  ]
}"#;
        let entries = parse_registry_backup_json(json).expect("should parse backup");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].hive, Hive::Hklm);
        assert_eq!(entries[0].previous, Some(3));
        assert_eq!(entries[1].hive, Hive::Hkcu);
        assert_eq!(entries[1].previous, None);
    }

    #[test]
    fn validates_tokens_and_backup_filenames() {
        assert!(validate_log_token("0123456789abcdef0123456789abcdef"));
        assert!(!validate_log_token("../evil"));
        assert!(validate_backup_filename("registry_backup_20261204_183000.json"));
        assert!(!validate_backup_filename("../registry_backup.json"));
        assert!(!validate_backup_filename("C:\\evil.json"));
        assert!(!validate_backup_filename("notes.txt"));
    }

    #[test]
    fn escapes_json_and_html_safely() {
        assert_eq!(json_escape("a\"b\\c\n"), "a\\\"b\\\\c\\n");
        assert_eq!(
            html_escape("<script>\"&'</script>"),
            "&lt;script&gt;&quot;&amp;&#x27;&lt;/script&gt;"
        );
    }
}
