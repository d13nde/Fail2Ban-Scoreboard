//! fail2ban-Scoreboard: analyzes fail2ban logfiles and writes a scoreboard html-page with
//! countries of origin.
//!
//! Version 1.0 - 2026-12-03
//! written by claude in Rust, prompted by Dietmar Ludmann.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::env;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::net::IpAddr;
use std::path::Path;
use std::process::exit;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Found,
    Ban,
    Restore,
    Unban,
}

struct Event {
    ts: i64,
    ip: u32,
    jail: u32,
    kind: Kind,
}

#[derive(Default)]
struct IpStat {
    bans: u64,
    found: u64,
    last_ban: i64,
    jails: BTreeSet<u32>,
    banned_now: u32,
    active: bool,
}

#[derive(Default, Clone)]
struct CountryStat {
    hosts: u64,
    bans: u64,
    found: u64,
    banned_hosts: u64,
}

#[derive(Default)]
struct JailStat {
    bans: u64,
    found: u64,
    hosts: HashSet<u32>,
    banned_now: u32,
}

struct Config {
    logs: Vec<String>,
    out: String,
    days: i64,
    top: usize,
    geoip: Option<String>,
}

fn parse_args() -> Config {
    let mut cfg = Config {
        logs: vec!["/var/log/fail2ban.log".into()],
        out: "fail2ban.html".into(),
        days: 7,
        top: 20,
        geoip: None,
    };
    let mut logs_given = false;
    let mut args = env::args().skip(1);
    while let Some(a) = args.next() {
        let mut next = |name: &str| {
            args.next().unwrap_or_else(|| {
                eprintln!("Wert für {name} fehlt");
                exit(2)
            })
        };
        match a.as_str() {
            "-l" | "--log" => {
                if !logs_given {
                    cfg.logs.clear();
                    logs_given = true;
                }
                cfg.logs.push(next("--log"));
            }
            "-o" | "--out" => cfg.out = next("--out"),
            "-d" | "--days" => cfg.days = next("--days").parse().unwrap_or(7),
            "-t" | "--top" => cfg.top = next("--top").parse().unwrap_or(50),
            "-g" | "--geoip" => cfg.geoip = Some(next("--geoip")),
            "-h" | "--help" => {
                println!(
                    "Verwendung: fail2ban_scoreboard [-l LOG]... [-o HTML] [-d TAGE] [-t ANZAHL] [-g MMDB]\n\
                     Standard:   -l /var/log/fail2ban.log -o fail2ban.html -d 7 -t 20\n\
                     -l darf mehrfach angegeben werden (z. B. fail2ban.log.1 und fail2ban.log).\n\
                     GeoIP:      -g sonst automatische Suche nach GeoLite2-Country/City.mmdb"
                );
                exit(0);
            }
            other => {
                eprintln!("Unbekannte Option: {other}");
                exit(2);
            }
        }
    }
    cfg
}

// --- Datumshilfen (ohne Crate), Algorithmus nach Howard Hinnant ---

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// "2026-11-23" + "10:15:30,123" -> Sekunden (Ortszeit des Logs, wie UTC behandelt)
fn parse_dt(date: &str, time: &str) -> Option<i64> {
    let d = date.as_bytes();
    let t = time.as_bytes();
    if d.len() != 10 || d[4] != b'-' || d[7] != b'-' || t.len() < 8 || t[2] != b':' || t[5] != b':' {
        return None;
    }
    let n = |s: Option<&str>| s?.parse::<i64>().ok();
    let (y, mo, dd) = (n(date.get(0..4))?, n(date.get(5..7))?, n(date.get(8..10))?);
    let (h, mi, se) = (n(time.get(0..2))?, n(time.get(3..5))?, n(time.get(6..8))?);
    Some(days_from_civil(y, mo, dd) * 86400 + h * 3600 + mi * 60 + se)
}

fn fmt_ts(t: i64) -> String {
    if t <= 0 {
        return "-".into();
    }
    let (y, m, d) = civil_from_days(t.div_euclid(86400));
    let s = t.rem_euclid(86400);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}", s / 3600, s % 3600 / 60, s % 60)
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn intern(map: &mut HashMap<String, u32>, names: &mut Vec<String>, s: &str) -> u32 {
    if let Some(&i) = map.get(s) {
        return i;
    }
    let i = names.len() as u32;
    names.push(s.to_string());
    map.insert(s.to_string(), i);
    i
}

// --- GeoIP ---

const GEOIP_CANDIDATES: [&str; 8] = [
    "/usr/share/GeoIP/GeoLite2-Country.mmdb",
    "/var/lib/GeoIP/GeoLite2-Country.mmdb",
    "/usr/local/share/GeoIP/GeoLite2-Country.mmdb",
    "/usr/share/GeoIP/GeoLite2-City.mmdb",
    "/var/lib/GeoIP/GeoLite2-City.mmdb",
    "/usr/local/share/GeoIP/GeoLite2-City.mmdb",
    "/usr/share/GeoIP/dbip-country-lite.mmdb",
    "/usr/share/GeoIP/dbip-city-lite.mmdb",
];

fn open_geoip(explicit: &Option<String>) -> Option<maxminddb::Reader<Vec<u8>>> {
    let path = match explicit {
        Some(p) => p.clone(),
        None => GEOIP_CANDIDATES.iter().find(|p| Path::new(p).exists())?.to_string(),
    };
    match maxminddb::Reader::open_readfile(&path) {
        Ok(r) => Some(r),
        Err(e) => {
            eprintln!("GeoIP-Datenbank {path} nicht lesbar: {e}");
            None
        }
    }
}

/// "Germany (DE)" bzw. "-" bei unbekannt/privat
fn lookup_country(db: &Option<maxminddb::Reader<Vec<u8>>>, host: &str) -> String {
    let Some(db) = db else { return "-".into() };
    let Ok(ip) = host.parse::<IpAddr>() else { return "-".into() };
    let Ok(rec) = db.lookup::<maxminddb::geoip2::Country>(ip) else { return "-".into() };
    let Some(c) = rec.country else { return "-".into() };
    let code = c.iso_code.unwrap_or("??");
    match c.names.as_ref().and_then(|n| n.get("en")) {
        Some(name) => format!("{name} ({code})"),
        None => code.to_string(),
    }
}

// --- HTML ---

const HEAD: &str = r#"<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>fail2ban Scoreboard</title>
<style>
:root { --bg:#fff; --fg:#1b1f23; --muted:#6a737d; --line:#e1e4e8; --head:#f6f8fa; --accent:#0b6bcb; --bad:#c62828; --ok:#2e7d32; }
@media (prefers-color-scheme: dark) {
  :root { --bg:#0f1318; --fg:#e6edf3; --muted:#8b949e; --line:#262c34; --head:#161b22; --accent:#58a6ff; --bad:#ff7b72; --ok:#56d364; }
}
body { font:15px/1.5 system-ui,sans-serif; background:var(--bg); color:var(--fg); margin:0; padding:2rem 1rem; }
main { max-width:1100px; margin:0 auto; }
h1 { margin:0 0 .25rem; }
h2 { margin:2rem 0 .5rem; font-size:1.15rem; }
.sub { color:var(--muted); margin-bottom:1.5rem; }
.cards { display:flex; gap:1rem; flex-wrap:wrap; margin-bottom:1.5rem; }
.card { flex:1 1 180px; border:1px solid var(--line); border-radius:8px; padding:.75rem 1rem; }
.card b { display:block; font-size:1.4rem; color:var(--accent); }
.wrap { overflow-x:auto; }
table { border-collapse:collapse; width:100%; }
th,td { padding:.45rem .7rem; border-bottom:1px solid var(--line); text-align:left; white-space:nowrap; }
th { background:var(--head); position:sticky; top:0; cursor:pointer; user-select:none; }
th:hover { color:var(--accent); }
th.asc::after { content:" \25B2"; font-size:.7em; }
th.desc::after { content:" \25BC"; font-size:.7em; }
td.n, th.n { text-align:right; font-variant-numeric:tabular-nums; }
code { font-family:ui-monospace,monospace; }
.bar { position:relative; min-width:140px; height:1.4rem; background:var(--head); border-radius:4px; overflow:hidden; }
.bar span { position:absolute; top:0; bottom:0; left:0; background:var(--accent); opacity:.4; }
.bar b { position:relative; display:block; padding:0 .5rem; font-weight:500; font-size:.85em; line-height:1.4rem; text-align:right; }
.bad { color:var(--bad); font-weight:600; }
.ok { color:var(--ok); }
</style>
</head>
<body>
<main>
"#;

const SORT_JS: &str = r#"
document.querySelectorAll('table.sortable').forEach(function (table) {
  var ths = table.tHead.rows[0].cells;
  var tbody = table.tBodies[0];
  Array.prototype.forEach.call(ths, function (th, col) {
    th.addEventListener('click', function () {
      var asc = !th.classList.contains('asc');
      if (!th.classList.contains('asc') && !th.classList.contains('desc')) {
        asc = th.dataset.t === 's'; // Text zuerst aufsteigend, Zahlen zuerst absteigend
      }
      Array.prototype.forEach.call(ths, function (h) { h.classList.remove('asc', 'desc'); });
      th.classList.add(asc ? 'asc' : 'desc');
      var num = th.dataset.t === 'n';
      var rows = Array.prototype.slice.call(tbody.rows);
      rows.sort(function (a, b) {
        var x = a.cells[col].dataset.v, y = b.cells[col].dataset.v, r;
        if (num) { r = parseFloat(x) - parseFloat(y); }
        else { r = x.localeCompare(y, undefined, { numeric: true }); }
        return asc ? r : -r;
      });
      rows.forEach(function (r) { tbody.appendChild(r); });
    });
  });
});
"#;

/// Zerlegt eine fail2ban-Logzeile in (Zeitstempel, Jail, Ereignisart, IP).
/// Gibt None zurück, wenn die Zeile kein auswertbares Ereignis ist.
fn parse_line(line: &str) -> Option<(i64, &str, Kind, &str)> {
    let mut it = line.split_whitespace();
    let (d, t) = (it.next()?, it.next()?);
    let ts = parse_dt(d, t)?;

    // Jail-Token "[sshd]" (das PID-Token "[1234]:" endet auf ':' und passt nicht)
    let mut jail = None;
    for tok in it.by_ref() {
        if tok.len() > 2 && tok.starts_with('[') && tok.ends_with(']') {
            jail = Some(&tok[1..tok.len() - 1]);
            break;
        }
    }
    let jail = jail?;

    let (kind, ip) = match it.next()? {
        "Found" => (Kind::Found, it.next()?),
        "Ban" => (Kind::Ban, it.next()?),
        "Unban" => (Kind::Unban, it.next()?),
        "Restore" => match it.next()? {
            "Ban" => (Kind::Restore, it.next()?),
            _ => return None,
        },
        "Increase" => match it.next()? {
            "Ban" => (Kind::Ban, it.next()?),
            _ => return None,
        },
        _ => return None,
    };
    // IPv4-mapped IPv6 (::ffff:1.2.3.4) normalisieren, Hostnamen verwerfen
    let ip = ip.strip_prefix("::ffff:").unwrap_or(ip);
    ip.parse::<IpAddr>().ok()?;
    Some((ts, jail, kind, ip))
}

/// Anteil in Prozent (0.0 bei total == 0)
fn share_pct(part: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        part as f64 / total as f64 * 100.0
    }
}

/// Mindestens 5 % (inklusive), exakt in ganzen Zahlen gerechnet
fn at_least_5_percent(part: u64, total: u64) -> bool {
    total > 0 && part * 100 >= total * 5
}

/// Tabellenzelle mit Balken und Prozentzahl; data-v dient der Sortierung
fn bar_cell(share: f64) -> String {
    format!(
        "<td data-v=\"{share}\"><div class=\"bar\"><span style=\"width:{share:.1}%\"></span><b>{share:.1} %</b></div></td>"
    )
}

/// Länder ab 5 % der Bans einzeln, der Rest als "Übrige Länder" (immer zuletzt)
fn group_countries(rows: &[(&str, &CountryStat)], total_bans: u64) -> Vec<(String, CountryStat)> {
    let mut shown: Vec<(String, CountryStat)> = Vec::new();
    let mut rest = CountryStat::default();
    let mut rest_any = false;
    for (name, c) in rows {
        if at_least_5_percent(c.bans, total_bans) {
            let label = if *name == "-" { "Unbekannt / privat" } else { *name };
            shown.push((label.to_string(), CountryStat::clone(c)));
        } else {
            rest.hosts += c.hosts;
            rest.bans += c.bans;
            rest.found += c.found;
            rest.banned_hosts += c.banned_hosts;
            rest_any = true;
        }
    }
    if rest_any {
        shown.push(("Übrige Länder".to_string(), rest));
    }
    shown
}

fn main() {
    let cfg = parse_args();

    let mut ip_map: HashMap<String, u32> = HashMap::new();
    let mut ip_names: Vec<String> = Vec::new();
    let mut jail_map: HashMap<String, u32> = HashMap::new();
    let mut jail_names: Vec<String> = Vec::new();
    let mut events: Vec<Event> = Vec::new();
    let mut lines = 0u64;

    for path in &cfg.logs {
        let file = File::open(path).unwrap_or_else(|e| {
            eprintln!("Kann {path} nicht öffnen: {e}");
            exit(1)
        });
        let mut reader = BufReader::with_capacity(1 << 20, file);
        let mut buf = Vec::new();
        loop {
            buf.clear();
            match reader.read_until(b'\n', &mut buf) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) => {
                    eprintln!("Lesefehler in {path}: {e}");
                    exit(1);
                }
            }
            lines += 1;
            let line = String::from_utf8_lossy(&buf);
            let Some((ts, jail, kind, ip)) = parse_line(&line) else { continue };

            let ip_id = intern(&mut ip_map, &mut ip_names, ip);
            let jail_id = intern(&mut jail_map, &mut jail_names, jail);
            events.push(Event { ts, ip: ip_id, jail: jail_id, kind });
        }
    }

    // Zeitraum relativ zum letzten Logeintrag (Log-Zeiten sind Ortszeit, Zeitzone unbekannt)
    events.sort_by_key(|e| e.ts);
    let newest = events.last().map(|e| e.ts).unwrap_or(0);
    let cutoff = newest - cfg.days * 86400;

    let mut ips: Vec<IpStat> = (0..ip_names.len()).map(|_| IpStat::default()).collect();
    let mut jails: Vec<JailStat> = (0..jail_names.len()).map(|_| JailStat::default()).collect();
    let mut banned: HashSet<(u32, u32)> = HashSet::new();
    let mut used = 0u64;

    for e in &events {
        let in_win = e.ts >= cutoff;
        let (i, j) = (e.ip as usize, e.jail as usize);
        match e.kind {
            Kind::Found => {
                if in_win {
                    ips[i].found += 1;
                    ips[i].jails.insert(e.jail);
                    ips[i].active = true;
                    jails[j].found += 1;
                    jails[j].hosts.insert(e.ip);
                    used += 1;
                }
            }
            Kind::Ban => {
                if in_win {
                    ips[i].bans += 1;
                    ips[i].last_ban = ips[i].last_ban.max(e.ts);
                    ips[i].jails.insert(e.jail);
                    ips[i].active = true;
                    jails[j].bans += 1;
                    jails[j].hosts.insert(e.ip);
                    used += 1;
                }
                banned.insert((e.ip, e.jail));
            }
            Kind::Restore => {
                banned.insert((e.ip, e.jail));
            }
            Kind::Unban => {
                banned.remove(&(e.ip, e.jail));
            }
        }
    }
    for &(ip, jail) in &banned {
        ips[ip as usize].banned_now += 1;
        ips[ip as usize].active = true;
        jails[jail as usize].banned_now += 1;
    }

    let geo = open_geoip(&cfg.geoip);
    if geo.is_none() && cfg.geoip.is_none() {
        eprintln!("Hinweis: keine GeoIP-Datenbank gefunden, Länderspalte bleibt leer (-g PFAD angeben).");
    }

    let mut rows: Vec<usize> = (0..ips.len()).filter(|&i| ips[i].active).collect();
    rows.sort_by(|&a, &b| {
        ips[b]
            .bans
            .cmp(&ips[a].bans)
            .then(ips[b].found.cmp(&ips[a].found))
            .then(ip_names[a].cmp(&ip_names[b]))
    });

    // Länder einmal pro Host auflösen und über ALLE aktiven Hosts aggregieren (nicht nur Top-N)
    let countries: HashMap<usize, String> =
        rows.iter().map(|&i| (i, lookup_country(&geo, &ip_names[i]))).collect();
    let mut by_country: HashMap<&str, CountryStat> = HashMap::new();
    for &i in &rows {
        let c = by_country.entry(countries[&i].as_str()).or_default();
        c.hosts += 1;
        c.bans += ips[i].bans;
        c.found += ips[i].found;
        if ips[i].banned_now > 0 {
            c.banned_hosts += 1;
        }
    }
    let mut country_rows: Vec<(&str, &CountryStat)> = by_country.iter().map(|(k, v)| (*k, v)).collect();
    country_rows.sort_by(|a, b| {
        b.1.bans.cmp(&a.1.bans).then(b.1.found.cmp(&a.1.found)).then(a.0.cmp(b.0))
    });

    let total_bans: u64 = ips.iter().map(|s| s.bans).sum();
    let total_found: u64 = ips.iter().map(|s| s.found).sum();
    let banned_hosts = ips.iter().filter(|s| s.banned_now > 0).count();

    let out = File::create(&cfg.out).unwrap_or_else(|e| {
        eprintln!("Kann {} nicht schreiben: {e}", cfg.out);
        exit(1)
    });
    let mut w = BufWriter::new(out);

    w.write_all(HEAD.as_bytes()).unwrap();
    writeln!(w, "<h1>fail2ban Scoreboard</h1>").unwrap();
    writeln!(
        w,
        "<div class=\"sub\">Letzte {} Tage bis {} (Zeit laut Log) · {} relevante Ereignisse aus {} Logzeilen</div>",
        cfg.days,
        fmt_ts(newest),
        used,
        lines
    )
    .unwrap();
    writeln!(
        w,
        "<div class=\"cards\">\n<div class=\"card\">Angreifer<b>{}</b></div>\n<div class=\"card\">Bans<b>{}</b></div>\n<div class=\"card\">Fehlversuche (Found)<b>{}</b></div>\n<div class=\"card\">Aktuell gesperrt<b>{}</b></div>\n</div>",
        rows.len(),
        total_bans,
        total_found,
        banned_hosts
    )
    .unwrap();

    // Tabelle: Hosts
    writeln!(w, "<h2>Hosts</h2>\n<div class=\"wrap\">\n<table class=\"sortable\">").unwrap();
    writeln!(
        w,
        "<thead><tr><th class=\"n\" data-t=\"n\">#</th><th data-t=\"s\">Host</th><th data-t=\"s\">Land</th><th class=\"n desc\" data-t=\"n\">Bans</th><th class=\"n\" data-t=\"n\">Fehlversuche</th><th data-t=\"s\">Jails</th><th data-t=\"n\">Letzter Ban</th><th data-t=\"n\">Status</th></tr></thead>\n<tbody>"
    )
    .unwrap();
    for (n, &i) in rows.iter().take(cfg.top).enumerate() {
        let s = &ips[i];
        let host = &ip_names[i];
        let country = countries[&i].as_str();
        let jail_list = s.jails.iter().map(|&j| jail_names[j as usize].as_str()).collect::<Vec<_>>().join(", ");
        let status = if s.banned_now > 0 {
            "<span class=\"bad\">gesperrt</span>"
        } else {
            "<span class=\"ok\">frei</span>"
        };
        writeln!(
            w,
            "<tr><td class=\"n\" data-v=\"{n1}\">{n1}</td><td data-v=\"{h}\"><code>{h}</code></td><td data-v=\"{c}\">{c}</td><td class=\"n\" data-v=\"{b}\">{b}</td><td class=\"n\" data-v=\"{f}\">{f}</td><td data-v=\"{jl}\">{jl}</td><td data-v=\"{lb}\">{lbt}</td><td data-v=\"{bn}\">{st}</td></tr>",
            n1 = n + 1,
            h = esc(host),
            c = esc(country),
            b = s.bans,
            f = s.found,
            jl = esc(&jail_list),
            lb = s.last_ban,
            lbt = fmt_ts(s.last_ban),
            bn = s.banned_now,
            st = status,
        )
        .unwrap();
    }
    writeln!(w, "</tbody>\n</table>\n</div>").unwrap();

    // Tabelle: Länder
    writeln!(w, "<h2>Länder (Anteil Bans ab 5 %)</h2>\n<div class=\"wrap\">\n<table class=\"sortable\">").unwrap();
    writeln!(
        w,
        "<thead><tr><th data-t=\"s\">Land</th><th class=\"n\" data-t=\"n\">Hosts</th><th class=\"n desc\" data-t=\"n\">Bans</th><th class=\"n\" data-t=\"n\">Anteil Bans</th><th class=\"n\" data-t=\"n\">Fehlversuche</th><th class=\"n\" data-t=\"n\">Aktuell gesperrt</th></tr></thead>\n<tbody>"
    )
    .unwrap();
    let shown = group_countries(&country_rows, total_bans);
    for (label, c) in &shown {
        let label = esc(label);
        writeln!(
            w,
            "<tr><td data-v=\"{label}\">{label}</td><td class=\"n\" data-v=\"{h}\">{h}</td><td class=\"n\" data-v=\"{b}\">{b}</td>{bar}<td class=\"n\" data-v=\"{f}\">{f}</td><td class=\"n\" data-v=\"{bh}\">{bh}</td></tr>",
            h = c.hosts,
            b = c.bans,
            bar = bar_cell(share_pct(c.bans, total_bans)),
            f = c.found,
            bh = c.banned_hosts,
        )
        .unwrap();
    }
    writeln!(w, "</tbody>\n</table>\n</div>").unwrap();

    // Tabelle: Jails
    let mut jail_rows: Vec<usize> = (0..jails.len()).collect();
    jail_rows.sort_by(|&a, &b| jails[b].bans.cmp(&jails[a].bans).then(jail_names[a].cmp(&jail_names[b])));
    writeln!(w, "<h2>Jails</h2>\n<div class=\"wrap\">\n<table class=\"sortable\">").unwrap();
    writeln!(
        w,
        "<thead><tr><th data-t=\"s\">Jail</th><th class=\"n desc\" data-t=\"n\">Bans</th><th class=\"n\" data-t=\"n\">Anteil Bans</th><th class=\"n\" data-t=\"n\">Fehlversuche</th><th class=\"n\" data-t=\"n\">Hosts</th><th class=\"n\" data-t=\"n\">Aktuell gesperrt</th></tr></thead>\n<tbody>"
    )
    .unwrap();
    for &j in &jail_rows {
        let s = &jails[j];
        let name = esc(&jail_names[j]);
        writeln!(
            w,
            "<tr><td data-v=\"{name}\">{name}</td><td class=\"n\" data-v=\"{b}\">{b}</td>{bar}<td class=\"n\" data-v=\"{f}\">{f}</td><td class=\"n\" data-v=\"{h}\">{h}</td><td class=\"n\" data-v=\"{bn}\">{bn}</td></tr>",
            b = s.bans,
            bar = bar_cell(share_pct(s.bans, total_bans)),
            f = s.found,
            h = s.hosts.len(),
            bn = s.banned_now,
        )
        .unwrap();
    }
    writeln!(w, "</tbody>\n</table>\n</div>\n</main>\n<script>{SORT_JS}</script>\n</body>\n</html>").unwrap();
    w.flush().unwrap();

    println!("{} Hosts, {} Ereignisse ausgewertet -> {}", rows.len(), used, cfg.out);
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- Datum/Zeit ---

    #[test]
    fn parse_dt_known_values() {
        assert_eq!(parse_dt("1970-01-01", "00:00:00,000"), Some(0));
        assert_eq!(parse_dt("2000-01-01", "00:00:00,000"), Some(946_684_800));
        assert_eq!(parse_dt("2000-01-01", "01:02:03,999"), Some(946_684_800 + 3723));
    }

    #[test]
    fn parse_dt_rejects_garbage() {
        assert_eq!(parse_dt("2026-11-23", "10:15"), None);
        assert_eq!(parse_dt("2026/11/23", "10:15:30,123"), None);
        assert_eq!(parse_dt("26-11-23", "10:15:30,123"), None);
        assert_eq!(parse_dt("2026-11-23", "10-15-30"), None);
        assert_eq!(parse_dt("abcd-ef-gh", "10:15:30,123"), None);
        assert_eq!(parse_dt("", ""), None);
    }

    #[test]
    fn civil_roundtrip_including_leap_day() {
        for (y, m, d) in [(1970, 1, 1), (2000, 2, 29), (2024, 2, 29), (2026, 11, 23), (2038, 1, 19), (1999, 12, 31)] {
            assert_eq!(civil_from_days(days_from_civil(y, m, d)), (y, m, d));
        }
    }

    #[test]
    fn fmt_ts_formats_and_handles_zero() {
        assert_eq!(fmt_ts(946_684_800), "2000-01-01 00:00:00");
        assert_eq!(fmt_ts(946_684_800 + 3723), "2000-01-01 01:02:03");
        assert_eq!(fmt_ts(0), "-");
    }

    // --- Zeilenparser ---

    const PREFIX: &str = "2026-11-23 10:15:30,123 fail2ban.actions        [1234]: NOTICE  ";

    fn ts() -> i64 {
        parse_dt("2026-11-23", "10:15:30,123").unwrap()
    }

    #[test]
    fn parse_line_ban_unban_found() {
        assert_eq!(parse_line(&format!("{PREFIX}[sshd] Ban 1.2.3.4")), Some((ts(), "sshd", Kind::Ban, "1.2.3.4")));
        assert_eq!(parse_line(&format!("{PREFIX}[sshd] Unban 1.2.3.4")), Some((ts(), "sshd", Kind::Unban, "1.2.3.4")));
        assert_eq!(
            parse_line(&format!("{PREFIX}[sshd] Found 1.2.3.4 - 2026-11-23 10:15:29")),
            Some((ts(), "sshd", Kind::Found, "1.2.3.4"))
        );
    }

    #[test]
    fn parse_line_restore_and_increase() {
        assert_eq!(
            parse_line(&format!("{PREFIX}[sshd] Restore Ban 1.2.3.4")),
            Some((ts(), "sshd", Kind::Restore, "1.2.3.4"))
        );
        assert_eq!(
            parse_line(&format!("{PREFIX}[sshd] Increase Ban 1.2.3.4 (1 # 2 -> 2026-11-25 10:00:00)")),
            Some((ts(), "sshd", Kind::Ban, "1.2.3.4"))
        );
    }

    #[test]
    fn parse_line_ipv6_and_ipv4_mapped() {
        assert_eq!(parse_line(&format!("{PREFIX}[sshd] Ban 2001:db8::1")), Some((ts(), "sshd", Kind::Ban, "2001:db8::1")));
        assert_eq!(parse_line(&format!("{PREFIX}[sshd] Ban ::ffff:8.8.8.8")), Some((ts(), "sshd", Kind::Ban, "8.8.8.8")));
    }

    #[test]
    fn parse_line_jail_names_with_dashes() {
        let line = format!("{PREFIX}[nginx-botsearch] Ban 8.8.8.8");
        let r = parse_line(&line).unwrap();
        assert_eq!(r.1, "nginx-botsearch");
    }

    #[test]
    fn parse_line_ignores_non_events() {
        // bereits gesperrt: erstes Token nach dem Jail ist die IP, keine Aktion
        assert_eq!(parse_line(&format!("{PREFIX}[sshd] 1.2.3.4 already banned")), None);
        // kein Jail-Token (PID-Token "[1234]:" darf nicht als Jail gelten)
        assert_eq!(parse_line(&format!("{PREFIX}Jail 'sshd' started")), None);
        // ungültige oder Hostname-Ziele
        assert_eq!(parse_line(&format!("{PREFIX}[sshd] Ban not-an-ip")), None);
        assert_eq!(parse_line(&format!("{PREFIX}[sshd] Ban example.com")), None);
        // unvollständig
        assert_eq!(parse_line(&format!("{PREFIX}[sshd] Ban")), None);
        assert_eq!(parse_line(&format!("{PREFIX}[sshd] Restore")), None);
        assert_eq!(parse_line(&format!("{PREFIX}[sshd] Restore Foo 1.2.3.4")), None);
        // Müll
        assert_eq!(parse_line(""), None);
        assert_eq!(parse_line("kaputte zeile"), None);
        assert_eq!(parse_line("2026-11-23"), None);
    }

    // --- Prozent, Balken, Länder ---

    #[test]
    fn share_pct_handles_zero_total() {
        assert_eq!(share_pct(5, 0), 0.0);
        assert_eq!(share_pct(1, 4), 25.0);
    }

    #[test]
    fn five_percent_is_inclusive() {
        assert!(at_least_5_percent(1, 20)); // exakt 5,0 %
        assert!(!at_least_5_percent(1, 21)); // 4,76 %
        assert!(at_least_5_percent(5, 100));
        assert!(!at_least_5_percent(4, 100));
        assert!(!at_least_5_percent(0, 0));
    }

    #[test]
    fn bar_cell_contains_width_text_and_sort_value() {
        let c = bar_cell(37.54);
        assert!(c.contains("data-v=\"37.54\""));
        assert!(c.contains("style=\"width:37.5%\""));
        assert!(c.contains("<b>37.5 %</b>"));
    }

    fn cs(hosts: u64, bans: u64) -> CountryStat {
        CountryStat { hosts, bans, found: bans * 2, banned_hosts: hosts }
    }

    #[test]
    fn group_countries_shows_exactly_five_percent_individually() {
        let (us, au) = (cs(19, 19), cs(1, 1));
        let rows = [("United States (US)", &us), ("Australia (AU)", &au)];
        let shown = group_countries(&rows, 20);
        assert_eq!(shown.len(), 2);
        assert_eq!(shown[1].0, "Australia (AU)");
    }

    #[test]
    fn group_countries_collects_rest_last() {
        let (us, au, de) = (cs(19, 19), cs(1, 1), cs(1, 1));
        let rows = [("United States (US)", &us), ("Australia (AU)", &au), ("Germany (DE)", &de)];
        let shown = group_countries(&rows, 21);
        assert_eq!(shown.len(), 2);
        assert_eq!(shown[0].0, "United States (US)");
        assert_eq!(shown[1].0, "Übrige Länder");
        assert_eq!(shown[1].1.hosts, 2);
        assert_eq!(shown[1].1.bans, 2);
        assert_eq!(shown[1].1.found, 4);
        assert_eq!(shown[1].1.banned_hosts, 2);
    }

    #[test]
    fn group_countries_renames_unknown_and_handles_zero_total() {
        let unknown = cs(1, 5);
        let shown = group_countries(&[("-", &unknown)], 5);
        assert_eq!(shown[0].0, "Unbekannt / privat");

        let none = cs(1, 0);
        let shown = group_countries(&[("-", &none)], 0);
        assert_eq!(shown.len(), 1);
        assert_eq!(shown[0].0, "Übrige Länder");
    }

    #[test]
    fn esc_escapes_html() {
        assert_eq!(esc("<a href=\"x\">&</a>"), "&lt;a href=&quot;x&quot;&gt;&amp;&lt;/a&gt;");
    }
}
