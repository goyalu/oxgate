//! Node.js, Cloudflare Workers, Bun, and framework virtual module recognition,
//! scoped package name parsing, and CLI binary -> package resolution.

use rustc_hash::FxHashMap;
use std::fs;
use std::path::Path;

/// Bare Node.js built-in module names (both root modules and subpath built-ins).
const NODE_BUILTINS: &[&str] = &[
    "assert",
    "assert/strict",
    "async_hooks",
    "buffer",
    "child_process",
    "cluster",
    "console",
    "constants",
    "crypto",
    "dgram",
    "diagnostics_channel",
    "dns",
    "dns/promises",
    "domain",
    "events",
    "fs",
    "fs/promises",
    "http",
    "http2",
    "https",
    "inspector",
    "inspector/promises",
    "module",
    "net",
    "os",
    "path",
    "path/posix",
    "path/win32",
    "perf_hooks",
    "process",
    "punycode",
    "querystring",
    "readline",
    "readline/promises",
    "repl",
    "sea",
    "sqlite",
    "stream",
    "stream/consumers",
    "stream/promises",
    "stream/web",
    "string_decoder",
    "sys",
    "test",
    "test/reporters",
    "timers",
    "timers/promises",
    "tls",
    "trace_events",
    "tty",
    "url",
    "util",
    "util/types",
    "v8",
    "vm",
    "wasi",
    "worker_threads",
    "zlib",
];

/// Returns true if `spec` is a Node.js built-in (e.g. `node:fs`, `fs`, `fs/promises`, `crypto`).
pub fn is_node_builtin(spec: &str) -> bool {
    if spec.starts_with("node:") {
        return true;
    }
    NODE_BUILTINS.binary_search(&spec).is_ok()
}

/// Returns true if `spec` is a runtime built-in or non-npm virtual protocol specifier.
pub fn is_runtime_builtin(spec: &str) -> bool {
    is_node_builtin(spec)
        || spec.starts_with("cloudflare:")
        || spec.starts_with("bun:")
        || spec == "bun"
        || spec.starts_with("deno:")
        || spec.starts_with("virtual:")
        || spec.starts_with("data:")
        || spec.starts_with("http://")
        || spec.starts_with("https://")
}

/// Returns true if `spec` is a SvelteKit built-in virtual module.
pub fn is_sveltekit_virtual(spec: &str) -> bool {
    spec.starts_with("$app/")
        || spec.starts_with("$env/")
        || spec == "$service-worker"
        || spec == "$types"
        || spec == "./$types"
        || spec.ends_with("/$types")
        || spec.ends_with("/$types.js")
        || spec.ends_with("/$types.d.ts")
}

/// Strip Vite/bundler query strings (`?raw`, `?url`, `?inline`, `?worker`) and hash fragments.
pub fn strip_specifier_query(spec: &str) -> &str {
    let without_query = spec.split('?').next().unwrap_or(spec);
    without_query.split('#').next().unwrap_or(without_query)
}

/// Extract the npm package name from a bare module specifier:
/// - `@scope/pkg/sub/path` -> `@scope/pkg`
/// - `pkg/sub/path` -> `pkg`
/// - Returns `None` for relative, absolute, URL, or `#subpath` specifiers.
pub fn extract_package_name(spec: &str) -> Option<String> {
    let clean = strip_specifier_query(spec).trim();
    if clean.is_empty()
        || clean.starts_with('.')
        || clean.starts_with('/')
        || clean.starts_with('#')
        || clean.starts_with('$')
        || clean.starts_with('~')
        || clean.contains("://")
        || clean.contains(':')
    {
        return None;
    }
    if let Some(rest) = clean.strip_prefix('@') {
        let mut parts = rest.split('/');
        let scope = parts.next()?;
        let name = parts.next()?;
        if scope.is_empty() || name.is_empty() {
            return None;
        }
        Some(format!("@{scope}/{name}"))
    } else {
        let first = clean.split('/').next()?;
        if first.is_empty() { None } else { Some(first.to_string()) }
    }
}

/// Built-in fallback mapping from well-known CLI binary names to npm package names.
pub fn known_binary_packages(bin: &str) -> &'static [&'static str] {
    match bin {
        "tsc" | "tsserver" => &["typescript"],
        "svelte-kit" => &["@sveltejs/kit"],
        "svelte-check" => &["svelte-check"],
        "storybook" | "start-storybook" | "build-storybook" => &[
            "storybook",
            "@storybook/sveltekit",
            "@storybook/svelte",
            "@storybook/react",
            "@storybook/vue3",
            "@storybook/nextjs",
            "@storybook/html",
        ],
        "test-storybook" => &["@storybook/test-runner"],
        "playwright" => &["playwright", "@playwright/test"],
        "paraglide-js" => &["@inlang/paraglide-js"],
        "biome" => &["@biomejs/biome"],
        "changeset" | "changesets" => &["@changesets/cli"],
        "commitlint" => &["@commitlint/cli"],
        "tailwindcss" | "tailwind" => &["tailwindcss", "@tailwindcss/cli"],
        "postcss" => &["postcss", "postcss-cli"],
        "babel" => &["@babel/cli", "@babel/core"],
        "jest" => &["jest"],
        "vitest" => &["vitest"],
        "vite" => &["vite"],
        "wrangler" => &["wrangler"],
        "eslint" => &["eslint"],
        "prettier" => &["prettier"],
        "lerna" => &["lerna"],
        "husky" => &["husky"],
        "knip" => &["knip"],
        "esbuild" => &["esbuild"],
        "concurrently" => &["concurrently"],
        "lint-staged" => &["lint-staged"],
        "terser" => &["terser"],
        "oxlint" => &["oxlint"],
        "oxfmt" => &["oxfmt"],
        "tsx" => &["tsx"],
        "ts-node" => &["ts-node"],
        "tsup" => &["tsup"],
        "rollup" => &["rollup"],
        "webpack" => &["webpack", "webpack-cli"],
        "turbo" => &["turbo"],
        "next" => &["next"],
        "nuxt" | "nuxi" => &["nuxt"],
        "astro" => &["astro"],
        "rimraf" => &["rimraf"],
        "cross-env" => &["cross-env"],
        "c8" => &["c8"],
        "nyc" => &["nyc"],
        "http-server" => &["http-server"],
        "wait-on" => &["wait-on"],
        _ => &[],
    }
}

/// Shell built-ins and standard OS tools that should never be flagged as missing npm binaries.
pub fn is_shell_or_system_bin(cmd: &str) -> bool {
    matches!(
        cmd,
        "awk"
            | "basename"
            | "bash"
            | "bun"
            | "cat"
            | "cd"
            | "chmod"
            | "chown"
            | "cp"
            | "curl"
            | "cut"
            | "date"
            | "deno"
            | "dirname"
            | "docker"
            | "echo"
            | "env"
            | "eval"
            | "exec"
            | "exit"
            | "export"
            | "false"
            | "find"
            | "gh"
            | "git"
            | "grep"
            | "gzip"
            | "head"
            | "jq"
            | "kill"
            | "ln"
            | "ls"
            | "make"
            | "mkdir"
            | "mv"
            | "node"
            | "npm"
            | "npx"
            | "open"
            | "pkill"
            | "pnpm"
            | "printf"
            | "pwd"
            | "python"
            | "python3"
            | "read"
            | "rm"
            | "rmdir"
            | "sed"
            | "set"
            | "sh"
            | "sleep"
            | "sort"
            | "source"
            | "tail"
            | "tar"
            | "tee"
            | "test"
            | "time"
            | "touch"
            | "tr"
            | "true"
            | "uniq"
            | "unset"
            | "unzip"
            | "wc"
            | "wget"
            | "which"
            | "xargs"
            | "yarn"
            | "zip"
            | "zsh"
            | "["
            | "[["
            | ":"
            | "."
    )
}

/// Build a binary-name -> package-name map by inspecting `node_modules/<dep>/package.json` `bin`
/// entries for all declared packages in the repository (fast O(deps) local file reads).
pub fn build_bin_to_package_map<'a>(
    repo_root: &Path,
    package_names: impl Iterator<Item = &'a str>,
) -> FxHashMap<String, Vec<String>> {
    let mut map: FxHashMap<String, Vec<String>> = FxHashMap::default();
    let nm = repo_root.join("node_modules");
    if !nm.is_dir() {
        return map;
    }

    for pkg in package_names {
        let pkg_json = nm.join(pkg).join("package.json");
        let Ok(raw) = fs::read_to_string(&pkg_json) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
            continue;
        };
        if let Some(bin) = val.get("bin") {
            match bin {
                serde_json::Value::String(_) => {
                    let bin_name = pkg.rsplit('/').next().unwrap_or(pkg).to_string();
                    map.entry(bin_name).or_default().push(pkg.to_string());
                }
                serde_json::Value::Object(obj) => {
                    for bin_name in obj.keys() {
                        map.entry(bin_name.clone()).or_default().push(pkg.to_string());
                    }
                }
                _ => {}
            }
        }
    }

    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_builtins_and_extracts_package_names() {
        assert!(is_runtime_builtin("node:fs/promises"));
        assert!(is_runtime_builtin("fs"));
        assert!(is_runtime_builtin("fs/promises"));
        assert!(is_runtime_builtin("crypto"));
        assert!(is_runtime_builtin("sqlite"));
        assert!(is_runtime_builtin("cloudflare:workers"));
        assert!(is_runtime_builtin("cloudflare:test"));
        assert!(!is_runtime_builtin("lodash"));
        assert!(!is_runtime_builtin("@scope/pkg"));

        assert_eq!(extract_package_name("@scope/pkg/sub/file.js").as_deref(), Some("@scope/pkg"));
        assert_eq!(extract_package_name("lodash/fp?raw").as_deref(), Some("lodash"));
        assert_eq!(extract_package_name("./local.js"), None);
        assert_eq!(extract_package_name("../parent"), None);
        assert_eq!(extract_package_name("$lib/utils"), None);
        assert_eq!(extract_package_name("#internal/x"), None);
        assert_eq!(extract_package_name("cloudflare:workers"), None);
    }
}
