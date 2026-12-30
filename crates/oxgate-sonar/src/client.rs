use crate::proto::QProfile;
use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use ureq::Agent;
use ureq::config::Config;

#[derive(Debug, Clone)]
pub struct SonarClientConfig {
    pub base_url: String,
    pub token: Option<String>,
    pub cf_access_client_id: Option<String>,
    pub cf_access_client_secret: Option<String>,
    pub wait: bool,
    pub wait_timeout: Duration,
}

#[derive(Debug, Clone)]
pub struct SubmitResult {
    pub project_key: String,
    pub task_id: String,
    pub ce_status: Option<String>,
    pub elapsed_ms: u64,
}

#[derive(Debug, Deserialize)]
struct SubmitResponseJson {
    #[serde(rename = "taskId")]
    task_id: String,
}

#[derive(Debug, Deserialize)]
struct CeTaskEnvelope {
    task: CeTaskBody,
}

#[derive(Debug, Deserialize)]
struct CeTaskBody {
    status: String,
    #[serde(rename = "errorMessage")]
    error_message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct QualityProfilesResponse {
    #[serde(default)]
    profiles: Vec<QualityProfileEntry>,
}

#[derive(Debug, Deserialize)]
struct QualityProfileEntry {
    key: String,
    name: String,
    language: String,
}

pub struct SonarClient {
    cfg: SonarClientConfig,
    agent: Agent,
    base_url: String,
}

impl SonarClient {
    pub fn new(cfg: SonarClientConfig) -> Self {
        // Use ring so static musl release builds don't require cmake/aws-lc-sys.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let http_cfg = Config::builder()
            .timeout_global(Some(Duration::from_secs(30)))
            .http_status_as_error(false)
            .build();
        let agent = Agent::new_with_config(http_cfg);
        let base_url = cfg.base_url.trim_end_matches('/').to_string();
        Self { cfg, agent, base_url }
    }

    /// Fetch default quality profiles from SonarQube so `metadata.qprofiles_per_language`
    /// is populated (prevents SonarQube 25.1 CE SQL error when the map is empty).
    pub fn fetch_default_qprofiles(&self) -> Result<BTreeMap<String, QProfile>> {
        let url = format!("{}/api/qualityprofiles/search?defaults=true", self.base_url);
        let mut req = self.agent.get(&url).header("Accept", "application/json");
        req = self.apply_auth(req);
        let mut resp =
            req.call().context("failed GET /api/qualityprofiles/search?defaults=true")?;
        let status = resp.status().as_u16();
        let text = resp.body_mut().read_to_string().unwrap_or_default();
        if status >= 400 {
            bail!(
                "SonarQube /api/qualityprofiles/search returned HTTP {status}: {}",
                truncate_for_log(&text)
            );
        }
        let parsed: QualityProfilesResponse = serde_json::from_str(&text).with_context(|| {
            format!("failed parsing quality profiles JSON: {}", truncate_for_log(&text))
        })?;
        let mut map = BTreeMap::new();
        for p in parsed.profiles {
            map.insert(
                p.language.clone(),
                QProfile { key: p.key, name: p.name, language: p.language, rules_updated_at: 0 },
            );
        }
        Ok(map)
    }

    pub fn submit_zip(
        &self,
        project_key: &str,
        project_name: &str,
        branch_name: Option<&str>,
        pr_key: Option<&str>,
        zip_bytes: &[u8],
    ) -> Result<SubmitResult> {
        let started = Instant::now();
        let mut url = format!(
            "{}/api/ce/submit?projectKey={}&projectName={}",
            self.base_url,
            url_encode(project_key),
            url_encode(project_name)
        );
        if let Some(pr) = pr_key {
            url.push_str("&characteristic=");
            url.push_str(&url_encode(&format!("pullRequest={pr}")));
            url.push_str("&characteristic=");
            url.push_str(&url_encode("branchType=PULL_REQUEST"));
        } else if let Some(br) = branch_name {
            url.push_str("&characteristic=");
            url.push_str(&url_encode(&format!("branch={br}")));
            url.push_str("&characteristic=");
            url.push_str(&url_encode("branchType=BRANCH"));
        }

        let boundary = "----oxgateSonarReportBoundary9f8a7b6c";
        let body = build_multipart_report(boundary, zip_bytes);

        let mut req = self
            .agent
            .post(&url)
            .header("Content-Type", format!("multipart/form-data; boundary={boundary}"))
            .header("Accept", "application/json");
        req = self.apply_auth(req);

        let mut resp = req
            .send(body.as_slice())
            .with_context(|| format!("failed POST /api/ce/submit for {project_key}"))?;
        let status = resp.status().as_u16();
        let text = resp.body_mut().read_to_string().unwrap_or_default();
        if status >= 400 {
            bail!(
                "SonarQube /api/ce/submit returned HTTP {status} for {project_key}: {}",
                truncate_for_log(&text)
            );
        }

        let parsed: SubmitResponseJson = serde_json::from_str(&text).with_context(|| {
            format!(
                "failed parsing SubmitResponse JSON for {project_key}: {}",
                truncate_for_log(&text)
            )
        })?;

        let ce_status =
            if self.cfg.wait { Some(self.wait_for_task(&parsed.task_id)?) } else { None };

        Ok(SubmitResult {
            project_key: project_key.to_string(),
            task_id: parsed.task_id,
            ce_status,
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    fn wait_for_task(&self, task_id: &str) -> Result<String> {
        let deadline = Instant::now() + self.cfg.wait_timeout;
        let url = format!("{}/api/ce/task?id={}", self.base_url, url_encode(task_id));
        let mut sleep_ms = 250u64;

        loop {
            let mut req = self.agent.get(&url).header("Accept", "application/json");
            req = self.apply_auth(req);
            let mut resp =
                req.call().with_context(|| format!("failed polling /api/ce/task for {task_id}"))?;
            let status = resp.status().as_u16();
            let text = resp.body_mut().read_to_string().unwrap_or_default();
            if status >= 400 {
                bail!("SonarQube /api/ce/task returned HTTP {status}: {}", truncate_for_log(&text));
            }
            let env: CeTaskEnvelope = serde_json::from_str(&text).with_context(|| {
                format!("failed parsing CE task JSON: {}", truncate_for_log(&text))
            })?;
            match env.task.status.as_str() {
                "SUCCESS" => return Ok("SUCCESS".into()),
                "FAILED" | "CANCELED" => {
                    let msg = env.task.error_message.unwrap_or_else(|| "no error message".into());
                    bail!("SonarQube CE task {task_id} ended with {}: {msg}", env.task.status);
                }
                _ => {
                    if Instant::now() >= deadline {
                        bail!("timed out waiting for SonarQube CE task {task_id}");
                    }
                    std::thread::sleep(Duration::from_millis(sleep_ms));
                    sleep_ms = (sleep_ms * 2).min(2000);
                }
            }
        }
    }

    fn apply_auth<B>(&self, mut req: ureq::RequestBuilder<B>) -> ureq::RequestBuilder<B> {
        if let Some(ref tok) = self.cfg.token
            && !tok.is_empty()
        {
            req = req.header("Authorization", format!("Bearer {tok}"));
        }
        if let Some(ref id) = self.cfg.cf_access_client_id
            && !id.is_empty()
        {
            req = req.header("CF-Access-Client-Id", id);
        }
        if let Some(ref sec) = self.cfg.cf_access_client_secret
            && !sec.is_empty()
        {
            req = req.header("CF-Access-Client-Secret", sec);
        }
        req
    }
}

fn build_multipart_report(boundary: &str, zip_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(zip_bytes.len() + 256);
    out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    out.extend_from_slice(
        b"Content-Disposition: form-data; name=\"report\"; filename=\"report.zip\"\r\n",
    );
    out.extend_from_slice(b"Content-Type: application/zip\r\n\r\n");
    out.extend_from_slice(zip_bytes);
    out.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    out
}

fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b':') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex_upper(b >> 4));
            out.push(hex_upper(b & 0x0f));
        }
    }
    out
}

fn hex_upper(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        10..=15 => (b'A' + (n - 10)) as char,
        _ => '0',
    }
}

fn truncate_for_log(s: &str) -> String {
    const MAX: usize = 300;
    if s.len() <= MAX {
        s.to_string()
    } else {
        let mut end = MAX;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &s[..end])
    }
}
