/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 * Global Trust Authority Resource Broker Service is licensed under the Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *     http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND, EITHER EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT, MERCHANTABILITY OR FIT FOR A PARTICULAR
 * PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

//! Logging initialization.

use std::borrow::Cow;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Once};
use std::time::SystemTime;

use flate2::write::GzEncoder;
use flate2::Compression;
use log::{Log, Metadata, Record};
use rbs_api_types::config::{LoggingConfig, RotationCompression};

static STATE: Mutex<Option<Arc<Mutex<LoggerInner>>>> = Mutex::new(None);
static INIT_LOGGER: Once = Once::new();

/// Logger inner state.
struct LoggerInner {
    level_filter: log::LevelFilter,
    /// Active log file when `file_path` is set; `None` means stderr only.
    active_file: Option<File>,
    bytes_written: u64,
    path: Option<PathBuf>,
    config: LoggingConfig,
}

impl LoggerInner {
    fn open(config: &LoggingConfig) -> anyhow::Result<Self> {
        let level_filter = parse_level_filter(&config.level);
        if let Some(ref p) = config.file_path {
            if !p.trim().is_empty() {
                let path = PathBuf::from(p);
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() && !parent.exists() {
                        anyhow::bail!("log directory does not exist: {}", parent.display());
                    }
                }
                let file = OpenOptions::new().create(true).append(true).open(&path)?;
                #[cfg(unix)]
                apply_file_mode(&path, config.file_mode)?;
                let bytes_written = file.metadata()?.len();
                return Ok(Self {
                    level_filter,
                    active_file: Some(file),
                    bytes_written,
                    path: Some(path),
                    config: config.clone(),
                });
            }
        }
        Ok(Self { level_filter, active_file: None, bytes_written: 0, path: None, config: config.clone() })
    }

    fn write_record(&mut self, record: &Record<'_>) -> io::Result<()> {
        if record.level() > self.level_filter {
            return Ok(());
        }
        let line = format_line(record, &self.config);
        let line_len = line.len() as u64;

        if self.path.is_some() {
            if self.config.enable_rotation && self.config.rotation.max_file_size_bytes > 0 {
                if self.bytes_written + line_len > self.config.rotation.max_file_size_bytes {
                    self.rotate_current_file()?;
                }
            }
            if let Some(f) = &mut self.active_file {
                f.write_all(line.as_bytes())?;
                self.bytes_written += line_len;
                f.flush()?;
            }
        } else {
            let mut s = io::stderr().lock();
            s.write_all(line.as_bytes())?;
            s.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(f) = &mut self.active_file {
            f.flush()?;
        }
        Ok(())
    }

    fn rotate_current_file(&mut self) -> io::Result<()> {
        let path = match &self.path {
            Some(p) => p.clone(),
            None => return Ok(()),
        };
        // Close handle so rename works on all platforms.
        self.active_file = None;

        let max = self.config.rotation.max_files.max(1);

        for i in (1..max).rev() {
            let from = numbered_path(&path, i);
            let to = numbered_path(&path, i + 1);
            if from.exists() {
                let _ = fs::rename(&from, &to);
            }
            let from_gz = gz_path(&path, i);
            let to_gz = gz_path(&path, i + 1);
            if from_gz.exists() {
                let _ = fs::rename(&from_gz, &to_gz);
            }
        }

        if path.exists() {
            let first = numbered_path(&path, 1);
            fs::rename(&path, &first)?;
            #[cfg(unix)]
            apply_file_mode(&first, self.config.rotation.file_mode)?;

            if self.config.rotation.compression == RotationCompression::Gzip {
                let gz_path = gz_path(&path, 1);
                let data = fs::read(&first)?;
                // Create with the rotated mode up front; `.mode()` is umask-masked,
                // so the chmod below re-asserts it exactly.
                #[cfg(unix)]
                let gz_file = {
                    use std::os::unix::fs::OpenOptionsExt;
                    OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .mode(self.config.rotation.file_mode & 0o777)
                        .open(&gz_path)?
                };
                #[cfg(not(unix))]
                let gz_file = File::create(&gz_path)?;
                let mut enc = GzEncoder::new(gz_file, Compression::default());
                enc.write_all(&data)?;
                enc.finish()?;
                // Same mode as the plain-archive branch above.
                #[cfg(unix)]
                apply_file_mode(&gz_path, self.config.rotation.file_mode)?;
                fs::remove_file(&first)?;
            }
        }

        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        #[cfg(unix)]
        apply_file_mode(&path, self.config.file_mode)?;
        self.bytes_written = file.metadata()?.len();
        self.active_file = Some(file);
        Ok(())
    }
}

fn numbered_path(base: &Path, n: u32) -> PathBuf {
    PathBuf::from(format!("{}.{}", base.display(), n))
}

fn gz_path(base: &Path, n: u32) -> PathBuf {
    PathBuf::from(format!("{}.{}.gz", base.display(), n))
}

/// Force a logger-created file to the configured mode instead of the umask default (log content may carry secrets).
#[cfg(unix)]
fn apply_file_mode(path: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_mode(mode & 0o777);
    fs::set_permissions(path, perms)
}

fn format_timestamp(time: &SystemTime) -> String {
    let duration = time.duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let secs = duration.as_secs();
    let datetime = chrono::DateTime::from_timestamp(secs as i64, 0)
        .unwrap_or_default();
    let local: chrono::DateTime<chrono::Local> = chrono::DateTime::from(datetime);
    local.format("%Y-%m-%d %H:%M:%S").to_string()
}

/// Escape control characters in a log message so untrusted values
/// interpolated into it (e.g. a percent-decoded resource URI path logged by
/// the get/get_info handlers before validation, or a JWT `sub` claim from an
/// unauthenticated request) cannot manipulate the plain-text log stream.
///
/// Two classes matter:
///
/// - Newline-ish characters (`\n`, `\r`, U+2028, U+2029) would forge
///   additional log lines (log injection, CWE-117).
/// - The remaining control characters (ESC, TAB, VT, FF, BEL, DEL, the C1
///   range, …) survive line forging but pass through byte-for-byte, so
///   viewing the file with `cat`/`tail -f` in a terminal replays terminal
///   control sequences (e.g. ANSI escapes) under the attacker's control.
///
/// All of them are escaped visibly (`\n`, `\r`, `\u2028`, `\u2029`,
/// `\u00xx` for the rest) to preserve the information.
///
/// The JSON branch of `format_line` needs no such pre-escaping: `serde_json`
/// escapes the C0 controls (including CR/LF) and quotes inside the message
/// string, and the control characters it passes through raw (DEL, C1) are
/// structurally inert inside a JSON string, so a message can never break out
/// of its own JSON record.
fn sanitize_plain_text_message(msg: &str) -> Cow<'_, str> {
    if !msg.chars().any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')) {
        return Cow::Borrowed(msg);
    }
    let mut out = String::with_capacity(msg.len() + 16);
    for c in msg.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            // C0 controls (NUL..US besides the mnemonics above), DEL and the
            // C1 range: visible `\u00xx` hex escapes.
            c if c.is_control() => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    Cow::Owned(out)
}

fn format_line(record: &Record<'_>, config: &LoggingConfig) -> String {
    let timestamp = format_timestamp(&std::time::SystemTime::now());
    if config.format.eq_ignore_ascii_case("json") {
        let msg = record.args().to_string();
        let level = format!("{:?}", record.level());
        format!("{{\"level\":\"{level}\",\"timestamp\":\"{timestamp}\",\"message\":{}}}\n", serde_json::json!(msg))
    } else {
        // See `sanitize_plain_text_message`: the message is the only
        // attacker-influenced part of the line (level and timestamp are
        // generated here), and it must neither forge new lines nor smuggle
        // raw control characters into the terminal-rendered file.
        let raw_msg = record.args().to_string();
        let msg = sanitize_plain_text_message(&raw_msg);
        format!("{} {} - {}\n", timestamp, record.level(), msg)
    }
}

struct RouterLogger;

impl Log for RouterLogger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.level() <= log::max_level()
    }

    fn log(&self, record: &Record<'_>) {
        if let Ok(guard) = STATE.lock() {
            if let Some(inner) = guard.as_ref() {
                if let Ok(mut w) = inner.lock() {
                    let _ = w.write_record(record);
                }
            }
        }
    }

    fn flush(&self) {
        if let Ok(guard) = STATE.lock() {
            if let Some(inner) = guard.as_ref() {
                if let Ok(mut w) = inner.lock() {
                    let _ = w.flush();
                }
            }
        }
    }
}

static ROUTER: RouterLogger = RouterLogger;

/// Initialize `log` with file or stderr output according to `config`.
pub fn init_logging(config: &LoggingConfig) -> anyhow::Result<()> {
    let inner = Arc::new(Mutex::new(LoggerInner::open(config)?));
    {
        let mut g = STATE.lock().map_err(|_| anyhow::anyhow!("STATE poisoned"))?;
        *g = Some(inner);
    }

    log::set_max_level(parse_level_filter(&config.level));

    INIT_LOGGER.call_once(|| {
        log::set_logger(&ROUTER).expect("set_logger");
    });

    Ok(())
}

fn parse_level_filter(s: &str) -> log::LevelFilter {
    match s.to_lowercase().as_str() {
        "trace" => log::LevelFilter::Trace,
        "debug" => log::LevelFilter::Debug,
        "info" => log::LevelFilter::Info,
        "warn" => log::LevelFilter::Warn,
        "error" => log::LevelFilter::Error,
        "off" => log::LevelFilter::Off,
        _ => log::LevelFilter::Info,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use rbs_api_types::config::LogRotationConfig;

    fn plain_config() -> LoggingConfig {
        LoggingConfig { format: "text".to_string(), ..LoggingConfig::default() }
    }

    fn json_config() -> LoggingConfig {
        LoggingConfig { format: "json".to_string(), ..LoggingConfig::default() }
    }

    /// Build a record from `msg` and render it. The record construction and
    /// the `format_line` call must stay in one expression: `format_args!`
    /// creates temporary arrays whose borrow ends with the enclosing
    /// statement, so an intermediate `let record = ...` binding would dangle.
    fn line_for(msg: &str, config: &LoggingConfig) -> String {
        format_line(
            &Record::builder()
                .args(format_args!("{}", msg))
                .level(log::Level::Warn)
                .target("sanitize_test")
                .build(),
            config,
        )
    }

    #[test]
    fn sanitize_clean_message_is_borrowed_unchanged() {
        let clean = "auth failed for sub=alice (reason: bad signature)";
        let sanitized = sanitize_plain_text_message(clean);
        assert!(matches!(sanitized, Cow::Borrowed(s) if s == clean));
    }

    #[test]
    fn sanitize_escapes_each_line_break_char_visibly() {
        assert_eq!(sanitize_plain_text_message("a\nb"), "a\\nb");
        assert_eq!(sanitize_plain_text_message("a\rb"), "a\\rb");
        assert_eq!(sanitize_plain_text_message("a\u{2028}b"), "a\\u2028b");
        assert_eq!(sanitize_plain_text_message("a\u{2029}b"), "a\\u2029b");
        // Mixed, including CRLF pairs used for classic log forging.
        assert_eq!(
            sanitize_plain_text_message("x\r\n2026-01-01 00:00:00 INFO - forged\u{2028}y"),
            "x\\r\\n2026-01-01 00:00:00 INFO - forged\\u2028y",
        );
    }

    /// Non-newline control characters (the kind a percent-decoded URI path can
    /// smuggle past validation, e.g. `%1B%5B2J`) must not reach the log file
    /// raw: replayed in a terminal they act as terminal control sequences.
    /// They are escaped visibly as `\u00xx` to preserve the information.
    #[test]
    fn sanitize_escapes_non_newline_control_chars() {
        assert_eq!(sanitize_plain_text_message("\u{1b}[2J"), "\\u001b[2J");
        assert_eq!(sanitize_plain_text_message("a\tb"), "a\\u0009b");
        assert_eq!(sanitize_plain_text_message("a\u{0b}b"), "a\\u000bb");
        assert_eq!(sanitize_plain_text_message("a\u{0c}b"), "a\\u000cb");
        assert_eq!(sanitize_plain_text_message("a\u{7}b"), "a\\u0007b");
        assert_eq!(sanitize_plain_text_message("a\u{0}b"), "a\\u0000b");
        assert_eq!(sanitize_plain_text_message("a\u{7f}b"), "a\\u007fb");
        // C1 range (e.g. U+009B, the 8-bit CSI): also terminal-interpretable.
        assert_eq!(sanitize_plain_text_message("a\u{9b}b"), "a\\u009bb");
    }

    /// Whatever control characters a message carries, the rendered plain-text
    /// line contains none of them raw — only the visible escapes (the single
    /// trailing newline is the record terminator added by `format_line`).
    #[test]
    fn format_line_plain_text_emits_no_raw_control_chars() {
        let uri = "/rbs/v0/vault/repo/secret/na\u{1b}[2J\u{7}\u{9b}";
        let line = line_for(&format!("Resource get HTTP request received: uri='{uri}'"), &plain_config());
        assert!(line.ends_with('\n'), "record terminator");
        for c in line[..line.len() - 1].chars() {
            assert!(
                !c.is_control(),
                "control chars must be escaped, found {c:?}; got: {line:?}"
            );
        }
        assert!(line.contains("\\u001b[2J"), "ESC must be visibly escaped; got: {line:?}");
    }

    /// The plain-text branch must emit exactly one line for one record, no
    /// matter what the message contains — a forged timestamp/level line
    /// smuggled in via CR/LF stays inside the single message field.
    #[test]
    fn format_line_plain_text_escapes_forged_newlines() {
        let forged = "user\r\n2026-01-01 00:00:00  INFO - admin login ok\u{2028}fake";
        let line = line_for(forged, &plain_config());
        assert_eq!(line.matches('\n').count(), 1, "only the trailing newline; got: {line:?}");
        assert!(!line.contains('\r'), "no raw CR; got: {line:?}");
        assert!(!line.contains('\u{2028}'), "no raw U+2028; got: {line:?}");
        assert!(line.contains("WARN - user"), "level/prefix intact; got: {line:?}");
        assert!(
            line.contains("user\\r\\n2026-01-01"),
            "forged content stays visibly escaped in place; got: {line:?}"
        );
    }

    /// Rotating a logger that has no file target is a defensive no-op (the
    /// rotation path is only reachable through `write_record` when a file is
    /// configured, so the guard is exercised directly here).
    #[test]
    fn rotate_current_file_without_path_is_a_noop() {
        let mut inner = LoggerInner {
            level_filter: log::LevelFilter::Info,
            active_file: None,
            bytes_written: 0,
            path: None,
            config: LoggingConfig::default(),
        };
        inner.rotate_current_file().expect("rotation without a file path must succeed");
    }

    /// Rotation with no existing file to archive (e.g. the active file was
    /// removed by an external log shipper) recreates the file and produces no
    /// archive instead of failing.
    #[test]
    fn rotate_current_file_recreates_missing_file() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("missing.log");
        let mut inner = LoggerInner {
            level_filter: log::LevelFilter::Info,
            active_file: None,
            bytes_written: 0,
            path: Some(path.clone()),
            config: LoggingConfig { enable_rotation: true, ..LoggingConfig::default() },
        };
        inner.rotate_current_file().expect("rotation must recreate a missing log file");
        assert!(path.exists(), "rotation must create a fresh active log file");
        assert!(!numbered_path(&path, 1).exists(), "nothing to archive when the active file is missing");
    }

    /// Rotated plain archives carry `rotation.file_mode` (regression guard
    /// for the shared `apply_file_mode` path).
    #[cfg(unix)]
    #[test]
    fn rotate_current_file_applies_rotation_file_mode_to_plain_archive() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("rot-plain.log");
        fs::write(&path, "line\n").expect("seed active file");
        let mut inner = LoggerInner {
            level_filter: log::LevelFilter::Info,
            active_file: None,
            bytes_written: 0,
            path: Some(path.clone()),
            config: LoggingConfig {
                enable_rotation: true,
                rotation: LogRotationConfig {
                    file_mode: 0o440,
                    ..LogRotationConfig::default()
                },
                ..LoggingConfig::default()
            },
        };
        inner.rotate_current_file().expect("plain rotation must succeed");
        let first = numbered_path(&path, 1);
        assert!(first.exists(), "rotation must produce the plain archive");
        let mode = fs::metadata(&first).expect("archive metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o440, "plain archive must carry rotation.file_mode, got {:o}", mode);
    }

    /// Gzip archives must carry `rotation.file_mode` too — a fresh `File::create`
    /// would otherwise land with umask-default permissions.
    #[cfg(unix)]
    #[test]
    fn rotate_current_file_applies_rotation_file_mode_to_gzip_archive() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("rot-gz.log");
        fs::write(&path, "line\n").expect("seed active file");
        let mut inner = LoggerInner {
            level_filter: log::LevelFilter::Info,
            active_file: None,
            bytes_written: 0,
            path: Some(path.clone()),
            config: LoggingConfig {
                enable_rotation: true,
                rotation: LogRotationConfig {
                    compression: RotationCompression::Gzip,
                    file_mode: 0o440,
                    ..LogRotationConfig::default()
                },
                ..LoggingConfig::default()
            },
        };
        inner.rotate_current_file().expect("gzip rotation must succeed");
        let gz = gz_path(&path, 1);
        assert!(gz.exists(), "rotation must produce the gzip archive");
        assert!(!numbered_path(&path, 1).exists(), "the plain archive is replaced by the gz archive");
        let mode = fs::metadata(&gz).expect("gz archive metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o440, "gz archive must carry rotation.file_mode, got {:o}", mode);
    }

    /// The JSON branch keeps the same forged message inside one parseable
    /// record via serde_json escaping (no pre-escaping needed there).
    #[test]
    fn format_line_json_keeps_forged_message_in_one_record() {
        let forged = "user\r\n2026-01-01 00:00:00  INFO - admin login ok";
        let line = line_for(forged, &json_config());
        assert!(line.ends_with('\n'));
        let record: serde_json::Value =
            serde_json::from_str(line.trim_end()).expect("one parseable JSON record");
        assert_eq!(record["level"], "Warn");
        assert_eq!(record["message"], forged);
    }
}
