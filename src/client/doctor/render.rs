use std::io::IsTerminal;

use super::model::{
    CheckStatus, DoctorCheckV2, DoctorOverallStatus, DoctorReportV2, DoctorSection, HostInfo,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ColorMode {
    #[default]
    Auto,
    Always,
    Never,
}

#[derive(Debug, Clone, Copy)]
pub struct RenderOptions {
    pub color: bool,
    pub verbose: bool,
    pub width: usize,
}

impl Default for RenderOptions {
    fn default() -> Self {
        Self {
            color: false,
            verbose: false,
            width: 78,
        }
    }
}

/// Resolve whether ANSI color should be emitted using exact standard precedence:
/// Always > Never > NO_COLOR (non-empty disables) > CLICOLOR_FORCE (non-empty & != "0" enables)
/// > CLICOLOR == "0" (disables) > stdout_is_tty.
pub fn resolve_color_enabled_with_env(
    mode: ColorMode,
    stdout_is_tty: bool,
    env: &dyn Fn(&str) -> Option<String>,
) -> bool {
    match mode {
        ColorMode::Always => return true,
        ColorMode::Never => return false,
        ColorMode::Auto => {}
    }

    if env("NO_COLOR").is_some_and(|v| !v.is_empty()) {
        return false;
    }
    if env("CLICOLOR_FORCE").is_some_and(|v| !v.is_empty() && v != "0") {
        return true;
    }
    if env("CLICOLOR").is_some_and(|v| v == "0") {
        return false;
    }
    stdout_is_tty
}

pub fn resolve_color_enabled(mode: ColorMode) -> bool {
    resolve_color_enabled_with_env(mode, std::io::stdout().is_terminal(), &|k| {
        std::env::var(k).ok()
    })
}

struct Ansi {
    enabled: bool,
}

impl Ansi {
    fn paint(&self, sgr: &str, text: &str) -> String {
        if self.enabled {
            format!("\x1b[{sgr}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    fn brand(&self, text: &str) -> String {
        self.paint("1;38;5;208", text)
    }

    fn ok(&self, text: &str) -> String {
        self.paint("1;32", text)
    }

    fn warn(&self, text: &str) -> String {
        self.paint("1;33", text)
    }

    fn fail(&self, text: &str) -> String {
        self.paint("1;31", text)
    }

    fn dim(&self, text: &str) -> String {
        self.paint("2", text)
    }

    fn bold(&self, text: &str) -> String {
        self.paint("1", text)
    }

    fn cyan(&self, text: &str) -> String {
        self.paint("36", text)
    }

    fn pill_ready(&self, text: &str) -> String {
        self.paint("1;7;32", text)
    }

    fn pill_warn(&self, text: &str) -> String {
        self.paint("1;7;33", text)
    }

    fn pill_fail(&self, text: &str) -> String {
        self.paint("1;7;31", text)
    }
}

fn pad_label(s: &str, target_width: usize) -> String {
    let len = s.chars().count();
    if len >= target_width {
        s.to_string()
    } else {
        format!("{s}{}", " ".repeat(target_width - len))
    }
}

fn extract_cluster_cores(report: &DoctorReportV2) -> Option<u64> {
    for section in &report.sections {
        for check in &section.checks {
            if check.id == "cluster.fleet"
                && check.status == CheckStatus::Pass
                && let Some(idx) = check.primary.find(" core(s)")
            {
                let prefix = &check.primary[..idx];
                if let Some(digits) = prefix.split(|c: char| !c.is_ascii_digit()).next_back()
                    && !digits.is_empty()
                    && let Ok(cores) = digits.parse::<u64>()
                {
                    return Some(cores);
                }
            }
        }
    }
    None
}

fn is_lan_mode(report: &DoctorReportV2) -> bool {
    report.sections.iter().any(|section| {
        section
            .checks
            .iter()
            .any(|check| check.id == "cluster.account" && check.primary == "unauthenticated LAN")
    })
}

fn format_status_pill(report: &DoctorReportV2, ansi: &Ansi) -> (String, String) {
    let cores = extract_cluster_cores(report);
    let lan = is_lan_mode(report);

    match report.status {
        DoctorOverallStatus::Ready => {
            let plain = match (lan, cores) {
                (true, Some(n)) => format!(" READY · LAN {n} CPUs "),
                (false, Some(n)) => format!(" READY · {n} CPUs "),
                (_, None) => " READY ".to_string(),
            };
            let styled = ansi.pill_ready(&plain);
            (plain, styled)
        }
        DoctorOverallStatus::Degraded => {
            let plain = format!(" {} WARN ", report.summary.warned);
            let styled = ansi.pill_warn(&plain);
            (plain, styled)
        }
        DoctorOverallStatus::Error => {
            let plain = if report.summary.warned > 0 {
                format!(
                    " {} FAILED · {} WARN ",
                    report.summary.failed, report.summary.warned
                )
            } else {
                format!(" {} FAILED ", report.summary.failed)
            };
            let styled = ansi.pill_fail(&plain);
            (plain, styled)
        }
    }
}

fn format_host_summary(host: &HostInfo) -> String {
    let mut parts = Vec::new();
    if let Some(ref release) = host.rustc_release {
        let mut s = format!("rustc {release}");
        if let Some(ref hash) = host.commit_hash
            && !hash.is_empty()
        {
            let short = hash.get(..8).unwrap_or(hash);
            s.push_str(&format!(" ({short})"));
        }
        parts.push(s);
    }
    if let Some(ref triple) = host.host_triple {
        parts.push(triple.clone());
    } else if host.rustc_release.is_none() && !host.os.is_empty() {
        parts.push(host.os.clone());
    }
    if let Some(ref glibc) = host.glibc_version {
        parts.push(format!("glibc {glibc}"));
    }
    parts.join(" · ")
}

fn render_check_row(out: &mut String, check: &DoctorCheckV2, verbose: bool, ansi: &Ansi) {
    let padded_label = pad_label(&check.label, 15);
    match check.status {
        CheckStatus::Pass => {
            let glyph = ansi.ok("✓");
            out.push_str(&format!("  {glyph} {padded_label} {}", check.primary));
            if let Some(ref meta) = check.meta
                && !meta.is_empty()
            {
                out.push_str(&ansi.dim(&format!("  · {meta}")));
            }
            out.push('\n');
        }
        CheckStatus::Warn => {
            let glyph = ansi.warn("!");
            out.push_str(&format!(
                "  {glyph} {padded_label} {}",
                ansi.warn(&check.primary)
            ));
            if let Some(ref meta) = check.meta
                && !meta.is_empty()
            {
                out.push_str(&ansi.dim(&format!("  · {meta}")));
            }
            out.push('\n');
        }
        CheckStatus::Fail => {
            let glyph = ansi.fail("✗");
            out.push_str(&format!(
                "  {glyph} {padded_label} {}",
                ansi.fail(&check.primary)
            ));
            if let Some(ref meta) = check.meta
                && !meta.is_empty()
            {
                out.push_str(&ansi.dim(&format!("  · {meta}")));
            }
            out.push('\n');
        }
        CheckStatus::Skip => {
            let mut plain = format!("  – {padded_label} {}", check.primary);
            if let Some(ref meta) = check.meta
                && !meta.is_empty()
            {
                plain.push_str(&format!("  · {meta}"));
            }
            out.push_str(&ansi.dim(&plain));
            out.push('\n');
        }
    }

    if verbose
        && let Some(ref detail) = check.detail
        && !detail.is_empty()
    {
        for line in detail.lines() {
            out.push_str(&format!("      {}\n", ansi.dim(line)));
        }
    }
}

fn render_section(out: &mut String, section: &DoctorSection, width: usize, verbose: bool, ansi: &Ansi) {
    let title_plain = match section.subtitle {
        Some(ref sub) if !sub.is_empty() => format!("{} ({sub})", section.title),
        _ => section.title.clone(),
    };
    let rule_len = width.saturating_sub(title_plain.chars().count() + 1).max(4);
    out.push_str(&format!(
        "{} {}\n",
        ansi.bold(&title_plain),
        ansi.dim(&"─".repeat(rule_len))
    ));

    if let Some(ref cs) = section.collapsed_skips
        && !verbose
    {
        for check in &section.checks {
            if check.status != CheckStatus::Skip {
                render_check_row(out, check, verbose, ansi);
            }
        }
        let skip_label = pad_label(&format!("Skipped ({})", cs.count), 15);
        let labels_joined = cs.labels.join(", ");
        let plain = if cs.reason.is_empty() {
            format!("  – {skip_label} {labels_joined}")
        } else {
            format!("  – {skip_label} {labels_joined}  · {}", cs.reason)
        };
        out.push_str(&ansi.dim(&plain));
        out.push('\n');
    } else {
        for check in &section.checks {
            render_check_row(out, check, verbose, ansi);
        }
    }
}

/// Render `DoctorReportV2` in Design A format (ends with a trailing `\n` for `print!`).
pub fn render_doctor_report(report: &DoctorReportV2, opts: RenderOptions) -> String {
    let width = if opts.width == 0 { 78 } else { opts.width };
    let ansi = Ansi {
        enabled: opts.color,
    };
    let mut out = String::new();

    if !report.fixes_applied.is_empty() {
        let fixes_title = "Applied fixes";
        let rule_len = width
            .saturating_sub(fixes_title.chars().count() + 1)
            .max(4);
        out.push_str(&format!(
            "{} {}\n",
            ansi.brand(fixes_title),
            ansi.dim(&"─".repeat(rule_len))
        ));
        for fix in &report.fixes_applied {
            let glyph = if fix.applied {
                ansi.ok("✓")
            } else {
                ansi.dim("–")
            };
            let id_padded = pad_label(&fix.fix_id, 18);
            let summary = if fix.applied {
                fix.summary.clone()
            } else {
                ansi.dim(&fix.summary)
            };
            out.push_str(&format!("  {glyph} {id_padded} {summary}\n"));
        }
        out.push('\n');
    }

    let (pill_plain, pill_styled) = format_status_pill(report, &ansi);
    let host_summary = format_host_summary(&report.host);
    let cli_style = crate::client::onboard::CliStyle::for_color(opts.color);
    let banner = crate::client::onboard::render_cli_card_banner(
        "shardc doctor",
        &report.cli_version,
        &pill_plain,
        &pill_styled,
        (!host_summary.is_empty()).then_some(host_summary.as_str()),
        width,
        &cli_style,
    );
    out.push_str(&banner);
    out.push('\n');

    for section in &report.sections {
        out.push('\n');
        render_section(&mut out, section, width, opts.verbose, &ansi);
    }

    if !report.remediations.is_empty() {
        out.push('\n');
        let next_title = "Next steps";
        let rule_len = width
            .saturating_sub(next_title.chars().count() + 1)
            .max(4);
        out.push_str(&format!(
            "{} {}\n",
            ansi.brand(next_title),
            ansi.dim(&"─".repeat(rule_len))
        ));
        for (idx, rem) in report.remediations.iter().enumerate() {
            let num = format!("{}.", idx + 1);
            out.push_str(&format!("  {num} {}\n", ansi.cyan(&rem.command)));
            if !rem.description.is_empty() {
                let indent = " ".repeat(2 + num.len() + 1);
                out.push_str(&format!("{indent}{}\n", ansi.dim(&rem.description)));
            }
        }
        let auto_count = report.remediations.iter().filter(|r| r.auto_fixable).count();
        if auto_count > 0 {
            out.push_str(&format!(
                "  Run {} to automatically repair {auto_count} local issue(s).\n",
                ansi.cyan("shardc doctor --fix")
            ));
        }
    }

    out.push('\n');
    let passed_str = ansi.ok(&format!("{} passed", report.summary.passed));
    let warned_raw = if report.summary.warned == 1 {
        "1 warning".to_string()
    } else {
        format!("{} warnings", report.summary.warned)
    };
    let warned_str = if report.summary.warned > 0 {
        ansi.warn(&warned_raw)
    } else {
        ansi.dim(&warned_raw)
    };
    let failed_raw = format!("{} failed", report.summary.failed);
    let failed_str = if report.summary.failed > 0 {
        ansi.fail(&failed_raw)
    } else {
        ansi.dim(&failed_raw)
    };

    let mut counts_parts = vec![passed_str, warned_str, failed_str];
    if report.summary.skipped > 0 {
        counts_parts.push(ansi.dim(&format!("{} skipped", report.summary.skipped)));
    }
    let sep = ansi.dim(" · ");
    let tail = ansi.dim(&format!(
        "  ({}ms)  ·  run shardc doctor --json or --verbose",
        report.elapsed_ms
    ));
    out.push_str(&format!("{}{tail}\n", counts_parts.join(&sep)));

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::doctor::model::{
        CheckCounts, CollapsedSkips, DOCTOR_SCHEMA_VERSION, FixResult, Remediation,
    };

    fn make_check(
        id: &str,
        label: &str,
        status: CheckStatus,
        primary: &str,
        meta: Option<&str>,
        detail: Option<&str>,
    ) -> DoctorCheckV2 {
        DoctorCheckV2 {
            id: id.to_string(),
            label: label.to_string(),
            status,
            primary: primary.to_string(),
            meta: meta.map(str::to_string),
            detail: detail.map(str::to_string),
            fix_id: None,
        }
    }

    fn base_report(host: HostInfo, sections: Vec<DoctorSection>) -> DoctorReportV2 {
        let mut report = DoctorReportV2 {
            schema_version: DOCTOR_SCHEMA_VERSION,
            ok: true,
            status: DoctorOverallStatus::Ready,
            elapsed_ms: 42,
            cli_version: "0.1.0".to_string(),
            host,
            summary: CheckCounts::default(),
            sections,
            remediations: Vec::new(),
            fixes_applied: Vec::new(),
        };
        report.finalize();
        report
    }

    #[test]
    fn resolve_color_enabled_respects_standard_precedence() {
        let empty_env = |_: &str| -> Option<String> { None };

        // Always overrides NO_COLOR and non-TTY
        let no_color_env = |k: &str| match k {
            "NO_COLOR" => Some("1".to_string()),
            _ => None,
        };
        assert!(resolve_color_enabled_with_env(
            ColorMode::Always,
            false,
            &no_color_env
        ));

        // Never overrides CLICOLOR_FORCE and TTY
        let clicolor_force_env = |k: &str| match k {
            "CLICOLOR_FORCE" => Some("1".to_string()),
            _ => None,
        };
        assert!(!resolve_color_enabled_with_env(
            ColorMode::Never,
            true,
            &clicolor_force_env
        ));

        // NO_COLOR=1 disables even on TTY + CLICOLOR_FORCE=1
        let no_color_and_force = |k: &str| match k {
            "NO_COLOR" => Some("1".to_string()),
            "CLICOLOR_FORCE" => Some("1".to_string()),
            _ => None,
        };
        assert!(!resolve_color_enabled_with_env(
            ColorMode::Auto,
            true,
            &no_color_and_force
        ));

        // Empty NO_COLOR="" does not disable
        let empty_no_color = |k: &str| match k {
            "NO_COLOR" => Some(String::new()),
            _ => None,
        };
        assert!(resolve_color_enabled_with_env(
            ColorMode::Auto,
            true,
            &empty_no_color
        ));

        // CLICOLOR_FORCE=1 enables on non-TTY
        assert!(resolve_color_enabled_with_env(
            ColorMode::Auto,
            false,
            &clicolor_force_env
        ));

        // CLICOLOR_FORCE=0 does not force color
        let force_zero = |k: &str| match k {
            "CLICOLOR_FORCE" => Some("0".to_string()),
            _ => None,
        };
        assert!(!resolve_color_enabled_with_env(
            ColorMode::Auto,
            false,
            &force_zero
        ));

        // CLICOLOR=0 disables on TTY
        let clicolor_zero = |k: &str| match k {
            "CLICOLOR" => Some("0".to_string()),
            _ => None,
        };
        assert!(!resolve_color_enabled_with_env(
            ColorMode::Auto,
            true,
            &clicolor_zero
        ));

        // Default Auto follows stdout_is_tty
        assert!(resolve_color_enabled_with_env(
            ColorMode::Auto,
            true,
            &empty_env
        ));
        assert!(!resolve_color_enabled_with_env(
            ColorMode::Auto,
            false,
            &empty_env
        ));
    }

    #[test]
    fn render_doctor_report_healthy_and_broken_plain_and_ansi() {
        // 1. Healthy cloud cluster (128 CPUs) on macOS (glibc omitted)
        let mac_host = HostInfo {
            rustc_release: Some("1.86.0".to_string()),
            commit_hash: Some("05f9846f893b09a1be1fc8560e33fc3c815cfecb".to_string()),
            host_triple: Some("aarch64-apple-darwin".to_string()),
            os: "macos".to_string(),
            glibc_version: None,
        };
        let healthy_cluster = DoctorSection::new(
            "cluster",
            "Cluster",
            Some("https://cloud.shardc.dev".to_string()),
            vec![
                make_check(
                    "cluster.endpoint",
                    "Endpoint",
                    CheckStatus::Pass,
                    "connected",
                    Some("12ms RTT"),
                    Some("tls=rustls, alpn=h2"),
                ),
                make_check(
                    "cluster.account",
                    "Account",
                    CheckStatus::Pass,
                    "tenant (acme)",
                    Some("16 max jobs"),
                    None,
                ),
                make_check(
                    "cluster.fleet",
                    "Fleet",
                    CheckStatus::Pass,
                    "4 worker(s), 128 core(s)",
                    Some("aarch64-apple-darwin · 0 active"),
                    None,
                ),
            ],
            None,
        );
        let healthy_report = base_report(mac_host, vec![healthy_cluster]);

        let plain = render_doctor_report(&healthy_report, RenderOptions::default());
        assert!(plain.ends_with('\n'));
        assert!(!plain.contains("\x1b["));
        assert!(plain.contains("◆ shardc doctor v0.1.0"));
        assert!(plain.contains(" READY · 128 CPUs "));
        assert!(plain.contains("rustc 1.86.0 (05f9846f) · aarch64-apple-darwin"));
        assert!(!plain.contains("glibc"));
        assert!(plain.contains("Cluster (https://cloud.shardc.dev) ─"));
        assert!(!plain.contains("tls=rustls, alpn=h2"));
        assert!(
            plain.contains("3 passed · 0 warnings · 0 failed  (42ms)  ·  run shardc doctor --json or --verbose\n")
        );

        // Verify header line width matches 78 plain chars
        let first_line = plain.lines().next().unwrap();
        assert_eq!(first_line.chars().count(), 78);

        // Color + verbose shows ANSI codes and detail line
        let colored_verbose = render_doctor_report(
            &healthy_report,
            RenderOptions {
                color: true,
                verbose: true,
                width: 0, // tests width == 0 fallback to 78
            },
        );
        assert!(colored_verbose.contains("\x1b["));
        assert!(colored_verbose.contains("      \x1b[2mtls=rustls, alpn=h2\x1b[0m"));

        // 2. Healthy LAN cluster (64 CPUs)
        let mut lan_report = healthy_report.clone();
        lan_report.sections[0].checks[1].primary = "unauthenticated LAN".to_string();
        lan_report.sections[0].checks[2].primary = "2 worker(s), 64 core(s)".to_string();
        let lan_plain = render_doctor_report(&lan_report, RenderOptions::default());
        assert!(lan_plain.contains(" READY · LAN 64 CPUs "));

        // 3. Broken report with collapsed skips, remediations + --fix hint, and all-None HostInfo
        let minimal_host = HostInfo {
            rustc_release: None,
            commit_hash: None,
            host_triple: None,
            os: "linux".to_string(),
            glibc_version: None,
        };
        let broken_cluster = DoctorSection::new(
            "cluster",
            "Cluster",
            None,
            vec![
                make_check(
                    "cluster.endpoint",
                    "Endpoint",
                    CheckStatus::Fail,
                    "unreachable",
                    Some("connection refused"),
                    Some("tcp connect 127.0.0.1:9 failed\ncheck coordinator service"),
                ),
                make_check(
                    "cluster.account",
                    "Account",
                    CheckStatus::Skip,
                    "skipped",
                    Some("coordinator unreachable"),
                    Some("detail only visible in verbose"),
                ),
                make_check(
                    "cluster.fleet",
                    "Fleet",
                    CheckStatus::Skip,
                    "skipped",
                    Some("coordinator unreachable"),
                    None,
                ),
            ],
            Some(CollapsedSkips {
                count: 2,
                labels: vec!["Account".to_string(), "Fleet".to_string()],
                reason: "coordinator unreachable".to_string(),
            }),
        );
        let setup_warn = DoctorSection::new(
            "setup",
            "Setup",
            None,
            vec![make_check(
                "setup.token",
                "Auth token",
                CheckStatus::Warn,
                "permissions too open (0644)",
                Some("/tmp/token"),
                None,
            )],
            None,
        );
        let mut broken_report = base_report(minimal_host, vec![broken_cluster, setup_warn]);
        broken_report.remediations = vec![
            Remediation {
                id: "check_coordinator".to_string(),
                priority: 15,
                auto_fixable: false,
                command: "shardc status".to_string(),
                description: "Verify coordinator address and network reachability".to_string(),
            },
            Remediation {
                id: "token_permissions".to_string(),
                priority: 20,
                auto_fixable: true,
                command: "chmod 600 /tmp/token".to_string(),
                description: "Restrict auth token file permissions to owner-only".to_string(),
            },
        ];

        let broken_plain = render_doctor_report(&broken_report, RenderOptions::default());
        assert!(broken_plain.ends_with('\n'));
        assert!(!broken_plain.contains("\x1b["));
        assert!(broken_plain.contains(" 1 FAILED · 1 WARN "));
        assert!(broken_plain.contains("│  linux"));
        assert!(broken_plain.contains("╭"));
        assert!(broken_plain.contains("╰"));
        assert!(broken_plain.contains("  – Skipped (2)     Account, Fleet  · coordinator unreachable"));
        assert!(!broken_plain.contains("detail only visible in verbose"));
        assert!(!broken_plain.contains("tcp connect 127.0.0.1:9 failed"));
        assert!(broken_plain.contains("Next steps ─"));
        assert!(broken_plain.contains("  1. shardc status\n"));
        assert!(broken_plain.contains("  2. chmod 600 /tmp/token\n"));
        assert!(broken_plain.contains(
            "  Run shardc doctor --fix to automatically repair 1 local issue(s)."
        ));
        assert!(broken_plain.contains("0 passed · 1 warning · 1 failed · 2 skipped"));

        // Verbose expands collapsed skips and detail lines
        let broken_verbose = render_doctor_report(
            &broken_report,
            RenderOptions {
                color: false,
                verbose: true,
                width: 78,
            },
        );
        assert!(!broken_verbose.contains("Skipped (2)"));
        assert!(broken_verbose.contains("      tcp connect 127.0.0.1:9 failed\n"));
        assert!(broken_verbose.contains("      check coordinator service\n"));
        assert!(broken_verbose.contains("  – Account         skipped  · coordinator unreachable\n"));
        assert!(broken_verbose.contains("      detail only visible in verbose\n"));
        assert!(broken_verbose.contains("  – Fleet           skipped  · coordinator unreachable\n"));
    }

    #[test]
    fn render_doctor_report_includes_applied_fixes_when_present() {
        let host = HostInfo {
            rustc_release: Some("1.86.0".to_string()),
            commit_hash: None,
            host_triple: Some("x86_64-unknown-linux-gnu".to_string()),
            os: "linux".to_string(),
            glibc_version: Some("2.39".to_string()),
        };
        let mut report = base_report(host, Vec::new());
        report.fixes_applied = vec![
            FixResult {
                fix_id: "token_permissions".to_string(),
                applied: true,
                summary: "hardened /home/user/.config/shardc/token to 0600".to_string(),
            },
            FixResult {
                fix_id: "daemon_restart".to_string(),
                applied: false,
                summary: "skipped (1 active build(s))".to_string(),
            },
        ];

        let plain = render_doctor_report(&report, RenderOptions::default());
        assert!(plain.starts_with("Applied fixes ─"));
        assert!(plain.contains("  ✓ token_permissions  hardened /home/user/.config/shardc/token to 0600\n"));
        assert!(plain.contains("  – daemon_restart     skipped (1 active build(s))\n"));
        assert!(plain.contains("rustc 1.86.0 · x86_64-unknown-linux-gnu · glibc 2.39"));
        assert!(plain.ends_with('\n'));
    }
}
