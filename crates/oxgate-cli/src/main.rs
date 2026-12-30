mod engine;

use crate::engine::{CheckOptions, SonarCaptureOptions, run_check_with_sonar};
use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use oxgate_core::{Config, GateStatus, discover_workspaces};
use oxgate_deps::{
    render_github_annotations as render_deps_github_annotations, render_json as render_deps_json,
    render_terminal as render_deps_terminal, run_deps,
};
use oxgate_js::all_rules;
use oxgate_reporters::{
    render_github_annotations, render_github_pr_comment, render_json, render_sarif, render_terminal,
};
use oxgate_sonar::{SonarClientConfig, dump_report_zips, publish_packages};
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

#[derive(Debug, Parser)]
#[command(
    name = "oxgate",
    version,
    about = "Server-free, single-binary Rust Quality Gate & dependency analyzer built on Oxc — 100x faster SonarQube + Knip replacement"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    Terminal,
    Json,
    Markdown,
    Sarif,
    GithubAnnotations,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum DepsOutputFormat {
    Terminal,
    Json,
    GithubAnnotations,
}

#[derive(Debug, clap::Args)]
struct SonarCliArgs {
    /// Publish scanner-report protobuf ZIP(s) asynchronously to a SonarQube server.
    #[arg(long = "sonar-url", env = "OXGATE_SONAR_URL")]
    url: Option<String>,

    /// SonarQube authentication token (Bearer).
    #[arg(long = "sonar-token", env = "SONAR_TOKEN")]
    token: Option<String>,

    /// Optional Cloudflare Access Client ID header for SonarQube.
    #[arg(long = "sonar-cf-client-id", env = "SONAR_CF_ACCESS_CLIENT_ID")]
    cf_client_id: Option<String>,

    /// Optional Cloudflare Access Client Secret header for SonarQube.
    #[arg(long = "sonar-cf-client-secret", env = "SONAR_CF_ACCESS_CLIENT_SECRET")]
    cf_client_secret: Option<String>,

    /// Optional branch name characteristic sent to SonarQube.
    #[arg(long = "sonar-branch")]
    branch: Option<String>,

    /// Optional pull request key characteristic sent to SonarQube.
    #[arg(long = "sonar-pr")]
    pr: Option<String>,

    /// Optional target branch name for pull request uploads.
    #[arg(long = "sonar-pr-base")]
    pr_base: Option<String>,

    /// Override the SonarQube project key when scanning a single package.
    #[arg(long = "sonar-project-key")]
    project_key: Option<String>,

    /// Wait for SonarQube Compute Engine task completion after submitting.
    #[arg(long = "sonar-wait")]
    wait: bool,

    /// Treat SonarQube upload/CE errors as fatal (default: non-fatal warning).
    #[arg(long = "sonar-strict")]
    strict: bool,

    /// Write generated SonarQube scanner-report ZIP(s) to this directory.
    #[arg(long = "sonar-dump-zip")]
    dump_zip: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Analyze a repository or monorepo and evaluate the Quality Gate.
    Check {
        /// Repository root directory (defaults to current directory).
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Git base reference for new-code PR gates (e.g. origin/main).
        #[arg(long, env = "OXGATE_BASE_REF")]
        base: Option<String>,

        /// Check staged git index changes instead of committed history (for pre-commit hooks).
        /// Diffs staged blobs against MERGE_HEAD during a merge, HEAD otherwise, or an explicit --base ref.
        #[arg(long, conflicts_with = "run_oxlint")]
        staged: bool,

        /// Path to oxgate.toml configuration file.
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Limit analysis to specific workspace package name(s).
        #[arg(short, long = "package")]
        packages: Vec<String>,

        /// Additional LCOV or Istanbul JSON coverage files to ingest.
        #[arg(long = "lcov")]
        extra_lcov: Vec<PathBuf>,

        /// External SARIF 2.1.0 files to fold into the Quality Gate (e.g. oxlint, semgrep, clippy).
        #[arg(long = "import-sarif")]
        sarif_inputs: Vec<PathBuf>,

        /// Automatically invoke `oxlint --format sarif` if available and merge into the Quality Gate.
        #[arg(long)]
        run_oxlint: bool,

        /// Primary stdout output format.
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Terminal)]
        format: OutputFormat,

        /// Write a GitHub PR Markdown comment to this file.
        #[arg(long)]
        markdown_out: Option<PathBuf>,

        /// Write a SARIF 2.1.0 report to this file.
        #[arg(long)]
        sarif_out: Option<PathBuf>,

        /// Write a full JSON metrics report to this file.
        #[arg(long)]
        json_out: Option<PathBuf>,

        /// Show pre-existing findings in terminal output even when --base is set.
        #[arg(long)]
        all_issues: bool,

        /// Disable copy-paste duplication detection.
        #[arg(long)]
        no_cpd: bool,

        /// Disable secret detection.
        #[arg(long)]
        no_secrets: bool,

        /// Ignore sonar-project.properties files.
        #[arg(long)]
        no_sonar_compat: bool,

        /// Exit 0 even if the Quality Gate fails (shadow / report-only mode).
        #[arg(long)]
        no_fail: bool,

        #[command(flatten)]
        sonar: Box<SonarCliArgs>,
    },

    /// Analyze unused/unlisted dependencies, unused files, and unused exports (fast Rust Knip replacement).
    Deps {
        /// Repository root directory (defaults to current directory).
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Path to oxgate.toml configuration file.
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Limit analysis to specific workspace path(s) or package name(s) (e.g. packages/foo).
        #[arg(short = 'W', long = "workspace")]
        workspaces: Vec<String>,

        /// Primary stdout output format.
        #[arg(short, long, value_enum, default_value_t = DepsOutputFormat::Terminal)]
        format: DepsOutputFormat,

        /// Write a full JSON report to this file.
        #[arg(long)]
        json_out: Option<PathBuf>,

        /// Exit 0 even if issues are found (report-only mode).
        #[arg(long)]
        no_fail: bool,
    },

    /// Generate a documented starter oxgate.toml in the current directory.
    Init {
        #[arg(default_value = "oxgate.toml")]
        output: PathBuf,
        #[arg(long)]
        force: bool,
    },

    /// Inspect existing sonar-project.properties across a monorepo and emit oxgate.toml.
    MigrateSonar {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(short, long)]
        write: Option<PathBuf>,
    },

    /// List all native analysis rules and their SonarQube rule ID mappings.
    Rules,
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("oxgate error: {err:#}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Check {
            path,
            base,
            staged,
            config,
            packages,
            extra_lcov,
            sarif_inputs,
            run_oxlint,
            format,
            markdown_out,
            sarif_out,
            json_out,
            all_issues,
            no_cpd,
            no_secrets,
            no_sonar_compat,
            no_fail,
            sonar,
        } => {
            let SonarCliArgs {
                url: sonar_url,
                token: sonar_token,
                cf_client_id: sonar_cf_client_id,
                cf_client_secret: sonar_cf_client_secret,
                branch: sonar_branch,
                pr: sonar_pr,
                pr_base: sonar_pr_base,
                project_key: sonar_project_key,
                wait: sonar_wait,
                strict: sonar_strict,
                dump_zip: sonar_dump_zip,
            } = *sonar;
            let want_sonar = sonar_url.is_some() || sonar_dump_zip.is_some();
            let sonar_capture = want_sonar.then_some(SonarCaptureOptions {
                project_key_override: sonar_project_key,
                branch_name: sonar_branch,
                pull_request_key: sonar_pr,
                target_branch_name: sonar_pr_base,
            });
            let (report, sonar_packages) = run_check_with_sonar(
                &CheckOptions {
                    repo_root: path,
                    config_path: config,
                    base_ref: base,
                    staged,
                    packages,
                    extra_lcov,
                    sarif_inputs,
                    run_oxlint,
                    disable_cpd: no_cpd,
                    disable_secrets: no_secrets,
                    disable_sonar_compat: no_sonar_compat,
                },
                sonar_capture.as_ref(),
            )?;

            if let Some(ref dump_dir) = sonar_dump_zip {
                let n = dump_report_zips(&sonar_packages, dump_dir).with_context(|| {
                    format!("failed writing Sonar ZIPs to {}", dump_dir.display())
                })?;
                eprintln!("oxgate: wrote {n} SonarQube report ZIP(s) to {}", dump_dir.display());
            }

            let mut sonar_failed = false;
            if let Some(url) = sonar_url {
                let cfg = SonarClientConfig {
                    base_url: url,
                    token: sonar_token,
                    cf_access_client_id: sonar_cf_client_id,
                    cf_access_client_secret: sonar_cf_client_secret,
                    wait: sonar_wait,
                    wait_timeout: Duration::from_mins(1),
                };
                let summary = publish_packages(&sonar_packages, &cfg);
                eprintln!(
                    "oxgate: published {}/{} SonarQube report(s) ({} error(s))",
                    summary.submitted.len(),
                    summary.submitted.len() + summary.errors.len(),
                    summary.errors.len()
                );
                for sub in &summary.submitted {
                    if let Some(ref st) = sub.ce_status {
                        eprintln!(
                            "  - {}: task {} ({}, {}ms)",
                            sub.project_key, sub.task_id, st, sub.elapsed_ms
                        );
                    }
                }
                for (key, err) in &summary.errors {
                    eprintln!("::warning::oxgate SonarQube publish failed for {key}: {err}");
                }
                if sonar_strict && !summary.errors.is_empty() {
                    sonar_failed = true;
                }
            }

            if let Some(p) = markdown_out {
                fs::write(&p, render_github_pr_comment(&report))
                    .with_context(|| format!("failed writing {}", p.display()))?;
            }
            if let Some(p) = sarif_out {
                fs::write(&p, render_sarif(&report))
                    .with_context(|| format!("failed writing {}", p.display()))?;
            }
            if let Some(p) = json_out {
                fs::write(&p, render_json(&report))
                    .with_context(|| format!("failed writing {}", p.display()))?;
            }

            let rendered = match format {
                OutputFormat::Terminal => render_terminal(&report, all_issues),
                OutputFormat::Json => render_json(&report),
                OutputFormat::Markdown => render_github_pr_comment(&report),
                OutputFormat::Sarif => render_sarif(&report),
                OutputFormat::GithubAnnotations => render_github_annotations(&report),
            };
            print!("{rendered}");

            if sonar_failed || (!no_fail && report.gate.status == GateStatus::Failed) {
                Ok(ExitCode::from(1))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }

        Commands::Deps { path, config, workspaces, format, json_out, no_fail } => {
            let repo_root = fs::canonicalize(&path).unwrap_or(path);
            let cfg = Config::load_or_default(&repo_root, config.as_deref())?;
            let report = run_deps(&repo_root, &cfg.deps, &workspaces)?;

            if let Some(p) = json_out {
                fs::write(&p, render_deps_json(&report))
                    .with_context(|| format!("failed writing {}", p.display()))?;
            }

            let rendered = match format {
                DepsOutputFormat::Terminal => render_deps_terminal(&report),
                DepsOutputFormat::Json => render_deps_json(&report),
                DepsOutputFormat::GithubAnnotations => render_deps_github_annotations(&report),
            };
            print!("{rendered}");

            if !no_fail && !report.passed { Ok(ExitCode::from(1)) } else { Ok(ExitCode::SUCCESS) }
        }

        Commands::Init { output, force } => {
            if output.exists() && !force {
                anyhow::bail!("{} already exists (pass --force to overwrite)", output.display());
            }
            let content = toml::to_string_pretty(&Config::default())?;
            fs::write(
                &output,
                format!("# oxgate configuration — Sonar-way Quality Gate defaults\n\n{content}"),
            )?;
            println!("Created {}", output.display());
            Ok(ExitCode::SUCCESS)
        }

        Commands::MigrateSonar { path, write } => {
            let workspaces = discover_workspaces(&path, true);
            let sonar_count = workspaces.iter().filter(|w| w.has_sonar_properties).count();
            println!(
                "Discovered {} workspace(s) ({} with sonar-project.properties).",
                workspaces.len(),
                sonar_count
            );

            let mut cfg = Config::default();
            for w in &workspaces {
                for ex in &w.coverage_exclusions {
                    if !cfg.coverage_exclusions.contains(ex) {
                        cfg.coverage_exclusions.push(ex.clone());
                    }
                }
            }
            let rendered = format!(
                "# Generated by `oxgate migrate-sonar` from {sonar_count} sonar-project.properties file(s)\n# oxgate reads per-package sonar-project.properties automatically while sonar_compat = true.\n\n{}",
                toml::to_string_pretty(&cfg)?
            );
            if let Some(dest) = write {
                fs::write(&dest, rendered)?;
                println!("Wrote {}", dest.display());
            } else {
                print!("{rendered}");
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Rules => {
            println!("| Rule ID | Sonar ID | Category | Default | Title |");
            println!("| :--- | :---: | :--- | :---: | :--- |");
            for r in all_rules() {
                println!(
                    "| `{}` | `{}` | {} | {} | {} |",
                    r.id,
                    r.sonar_id,
                    r.category.as_str(),
                    r.default_severity.as_str(),
                    r.title
                );
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}
