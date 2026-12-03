//! Integrationstests: starten das echte Binary mit Test-Logs und prüfen das erzeugte HTML.
//! GeoIP: tests/fixtures/test.mmdb (8.8.8.0/24 = US, 1.2.3.0/24 = AU, 2001:db8::/32 = DE).
//! Neu erzeugen mit: python3 tests/fixtures/make_test_mmdb.py

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// Temporäres Verzeichnis, das beim Verlassen aufgeräumt wird.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("f2b_scoreboard_test_{}_{}", std::process::id(), n));
        fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture_db() -> String {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/test.mmdb").to_string_lossy().into_owned()
}

struct Run {
    html: String,
    success: bool,
    stderr: String,
}

/// Schreibt die Logs, startet das Binary und liest das HTML.
/// `geoip`: None = Test-Datenbank, Some(pfad) = anderer Pfad (z. B. nicht vorhandener).
fn run(logs: &[String], extra: &[&str], geoip: Option<&str>) -> Run {
    let tmp = TempDir::new();
    let out = tmp.path().join("out.html");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fail2ban_scoreboard"));
    for (i, content) in logs.iter().enumerate() {
        let p = tmp.path().join(format!("log{i}.log"));
        fs::write(&p, content).unwrap();
        cmd.arg("-l").arg(p);
    }
    cmd.arg("-o").arg(&out);
    cmd.arg("-g").arg(geoip.map(String::from).unwrap_or_else(fixture_db));
    cmd.args(extra);
    let output = cmd.output().expect("Binary konnte nicht gestartet werden");
    Run {
        html: fs::read_to_string(&out).unwrap_or_default(),
        success: output.status.success(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn run_ok(log: &str, extra: &[&str]) -> String {
    let r = run(&[log.to_string()], extra, None);
    assert!(r.success, "Binary fehlgeschlagen: {}", r.stderr);
    r.html
}

// --- Hilfen zum Lesen des HTML ---

fn strip_tags(s: &str) -> String {
    let (mut out, mut in_tag) = (String::new(), false);
    for ch in s.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.trim().to_string()
}

/// Zeilen der Tabelle unter der Überschrift `<h2>{heading}...`, jede Zelle ohne Tags.
fn table_rows(html: &str, heading: &str) -> Vec<Vec<String>> {
    let start = html.find(&format!("<h2>{heading}")).unwrap_or_else(|| panic!("Überschrift {heading} fehlt"));
    let rest = &html[start..];
    let body = &rest[rest.find("<tbody>").unwrap() + 7..rest.find("</tbody>").unwrap()];
    body.split("<tr>")
        .skip(1)
        .map(|tr| tr.split("</td>").filter(|c| c.contains("<td")).map(strip_tags).collect())
        .collect()
}

fn line(date_time: &str, jail: &str, what: &str) -> String {
    format!("{date_time} fail2ban.actions        [1]: NOTICE  [{jail}] {what}\n")
}

// --- Tests ---

#[test]
fn counts_bans_found_and_status() {
    let log = [
        line("2026-11-23 10:00:00,000", "sshd", "Found 1.2.3.4 - 2026-11-23 10:00:00"),
        line("2026-11-23 10:00:05,000", "sshd", "Found 1.2.3.4 - 2026-11-23 10:00:05"),
        line("2026-11-23 10:00:06,000", "sshd", "Ban 1.2.3.4"),
        line("2026-11-23 10:30:00,000", "sshd", "Increase Ban 1.2.3.4 (1 # 2 -> 2026-11-25 10:00:00)"),
        line("2026-11-24 09:00:00,000", "nginx-botsearch", "Ban 8.8.8.8"),
        line("2026-11-24 10:00:00,000", "nginx-botsearch", "Unban 8.8.8.8"),
    ]
    .concat();
    let rows = table_rows(&run_ok(&log, &[]), "Hosts");
    assert_eq!(rows.len(), 2);

    // Spalten: #, Host, Land, Bans, Fehlversuche, Jails, Letzter Ban, Status
    assert_eq!(rows[0][1], "1.2.3.4");
    assert_eq!(rows[0][2], "Australia (AU)");
    assert_eq!(rows[0][3], "2"); // Ban + Increase Ban
    assert_eq!(rows[0][4], "2"); // Found
    assert_eq!(rows[0][5], "sshd");
    assert_eq!(rows[0][6], "2026-11-23 10:30:00");
    assert_eq!(rows[0][7], "gesperrt");

    assert_eq!(rows[1][1], "8.8.8.8");
    assert_eq!(rows[1][2], "United States (US)");
    assert_eq!(rows[1][3], "1");
    assert_eq!(rows[1][5], "nginx-botsearch");
    assert_eq!(rows[1][7], "frei");
}

#[test]
fn restore_ban_sets_status_but_is_not_counted() {
    let log = line("2026-11-23 10:00:00,000", "sshd", "Restore Ban 8.8.8.8");
    let rows = table_rows(&run_ok(&log, &[]), "Hosts");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0][3], "0");
    assert_eq!(rows[0][7], "gesperrt");
}

#[test]
fn ignores_garbage_already_banned_and_foreign_lines() {
    let log = format!(
        "kaputte zeile\n\n{}{}{}{}",
        line("2026-11-23 10:00:00,000", "sshd", "1.2.3.4 already banned"),
        "2026-11-23 10:00:01,000 fail2ban.server         [1]: INFO    Jail 'sshd' started\n",
        line("2026-11-23 10:00:02,000", "sshd", "Ban example.com"),
        line("2026-11-23 10:00:03,000", "sshd", "Ban 8.8.8.8"),
    );
    let rows = table_rows(&run_ok(&log, &[]), "Hosts");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0][1], "8.8.8.8");
}

#[test]
fn window_is_relative_to_last_log_entry() {
    let log = [
        line("2026-01-01 10:00:00,000", "sshd", "Ban 9.9.9.9"),
        line("2026-11-23 10:00:00,000", "sshd", "Ban 1.2.3.4"),
    ]
    .concat();

    // 7 Tage: 9.9.9.9 hat im Fenster keinen Ban, ist laut Log aber noch gesperrt
    let rows = table_rows(&run_ok(&log, &["-d", "7"]), "Hosts");
    assert_eq!(rows.len(), 2);
    let old = rows.iter().find(|r| r[1] == "9.9.9.9").unwrap();
    assert_eq!(old[3], "0");
    assert_eq!(old[7], "gesperrt");
    assert_eq!(rows.iter().find(|r| r[1] == "1.2.3.4").unwrap()[3], "1");

    // 400 Tage: beide Bans zählen
    let rows = table_rows(&run_ok(&log, &["-d", "400"]), "Hosts");
    assert_eq!(rows.iter().find(|r| r[1] == "9.9.9.9").unwrap()[3], "1");
}

#[test]
fn country_table_threshold_is_inclusive_at_five_percent() {
    // 19 Bans US + 1 Ban AU = AU exakt 5,0 %
    let mut log: String = (1..=19).map(|i| line("2026-11-23 10:00:00,000", "sshd", &format!("Ban 8.8.8.{i}"))).collect();
    log += &line("2026-11-23 11:00:00,000", "sshd", "Ban 1.2.3.4");

    let rows = table_rows(&run_ok(&log, &[]), "Länder");
    // Spalten: Land, Hosts, Bans, Anteil Bans, Fehlversuche, Aktuell gesperrt
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0][0], "United States (US)");
    assert_eq!(rows[0][3], "95.0 %");
    assert_eq!(rows[1][0], "Australia (AU)");
    assert_eq!(rows[1][3], "5.0 %");
}

#[test]
fn country_table_collects_small_countries_in_rest_row() {
    // 19 US, 1 AU, 1 DE -> AU und DE je 4,76 % -> "Übrige Länder" (9,5 %)
    let mut log: String = (1..=19).map(|i| line("2026-11-23 10:00:00,000", "sshd", &format!("Ban 8.8.8.{i}"))).collect();
    log += &line("2026-11-23 11:00:00,000", "sshd", "Ban 1.2.3.4");
    log += &line("2026-11-23 11:01:00,000", "sshd", "Ban 2001:db8::1");

    let rows = table_rows(&run_ok(&log, &[]), "Länder");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0][0], "United States (US)");
    assert_eq!(rows[0][3], "90.5 %");
    assert_eq!(rows[1][0], "Übrige Länder");
    assert_eq!(rows[1][1], "2"); // Hosts
    assert_eq!(rows[1][2], "2"); // Bans
    assert_eq!(rows[1][3], "9.5 %");
}

#[test]
fn unknown_and_private_ips_are_labelled() {
    let log = line("2026-11-23 10:00:00,000", "sshd", "Ban 10.0.0.5");
    let html = run_ok(&log, &[]);
    assert_eq!(table_rows(&html, "Hosts")[0][2], "-");
    assert_eq!(table_rows(&html, "Länder")[0][0], "Unbekannt / privat");
}

#[test]
fn jail_table_has_share_bars() {
    let log = [
        line("2026-11-23 10:00:00,000", "sshd", "Ban 8.8.8.1"),
        line("2026-11-23 10:00:01,000", "sshd", "Ban 8.8.8.2"),
        line("2026-11-23 10:00:02,000", "sshd", "Ban 8.8.8.3"),
        line("2026-11-23 10:00:03,000", "nginx-botsearch", "Ban 8.8.8.4"),
        line("2026-11-23 10:00:04,000", "sshd", "Found 8.8.8.5 - 2026-11-23 10:00:04"),
    ]
    .concat();
    let html = run_ok(&log, &[]);
    let rows = table_rows(&html, "Jails");
    // Spalten: Jail, Bans, Anteil Bans, Fehlversuche, Hosts, Aktuell gesperrt
    assert_eq!(rows[0], ["sshd", "3", "75.0 %", "1", "4", "3"]);
    assert_eq!(rows[1], ["nginx-botsearch", "1", "25.0 %", "0", "1", "1"]);

    let jails = &html[html.find("<h2>Jails").unwrap()..];
    assert!(jails.contains("style=\"width:75.0%\""));
    assert!(jails.contains("style=\"width:25.0%\""));
    assert!(jails.contains("<th class=\"n\" data-t=\"n\">Anteil Bans</th>"));
}

#[test]
fn multiple_logs_are_merged_in_time_order() {
    let older = line("2026-11-23 10:00:00,000", "sshd", "Ban 8.8.8.8");
    let newer = line("2026-11-23 12:00:00,000", "sshd", "Unban 8.8.8.8");
    // Reihenfolge der Dateien auf der Kommandozeile darf keine Rolle spielen
    for logs in [[older.clone(), newer.clone()], [newer, older]] {
        let r = run(&logs, &[], None);
        assert!(r.success, "{}", r.stderr);
        let rows = table_rows(&r.html, "Hosts");
        assert_eq!(rows[0][3], "1");
        assert_eq!(rows[0][7], "frei");
    }
}

#[test]
fn top_option_limits_host_rows_but_not_country_stats() {
    let log: String = (1..=5).map(|i| line("2026-11-23 10:00:00,000", "sshd", &format!("Ban 8.8.8.{i}"))).collect();
    let html = run_ok(&log, &["-t", "2"]);
    assert_eq!(table_rows(&html, "Hosts").len(), 2);
    let countries = table_rows(&html, "Länder");
    assert_eq!(countries[0][1], "5"); // alle 5 Hosts in der Länderstatistik
}

#[test]
fn works_without_geoip_database() {
    let log = line("2026-11-23 10:00:00,000", "sshd", "Ban 8.8.8.8");
    let r = run(&[log], &[], Some("/nonexistent/none.mmdb"));
    assert!(r.success);
    assert_eq!(table_rows(&r.html, "Hosts")[0][2], "-");
}

#[test]
fn missing_log_file_fails_with_message() {
    let r = run(&[], &["-l", "/nonexistent/fail2ban.log"], None);
    assert!(!r.success);
    assert!(r.stderr.contains("nicht öffnen"), "stderr: {}", r.stderr);
}

#[test]
fn html_is_sortable_and_escaped() {
    let log = line("2026-11-23 10:00:00,000", "a&b", "Ban 8.8.8.8");
    let html = run_ok(&log, &[]);
    assert_eq!(html.matches("<table class=\"sortable\">").count(), 3);
    assert!(html.contains("data-v=\"8.8.8.8\""));
    assert!(html.contains("a&amp;b"));
    assert!(!html.contains("a&b<"));
    assert!(html.contains("table.sortable"));
}
