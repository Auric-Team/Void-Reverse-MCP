//! Automated documentation and CI workflow parity tests.
//!
//! Verifies that:
//! - `docs/TOOLS.md` matches live `void-reverse-mcp --list-tools` verbatim (all 107 tools,
//!   modules, policies, MCP annotations, parameter names, 2 static resources, 11 templates,
//!   and 8 workflow prompts — zero missing, zero stale/extra headings).
//! - Every ```json fenced block in `README.md` and `docs/*.md` parses strictly via `serde_json`.
//! - Every relative Markdown link and in-file `#anchor` resolves cleanly.
//! - Zero placeholder markers (`TODO`, `FIXME`, `TBD`, `COMING SOON`, `Lorem ipsum`) exist.
//! - `.github/workflows/ci.yml` and `.github/workflows/release.yml` exist and are structurally sound.

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn load_live_manifest() -> Value {
    let exe = env!("CARGO_BIN_EXE_void-reverse-mcp");
    let out = Command::new(exe)
        .arg("--list-tools")
        .output()
        .expect("failed to execute void-reverse-mcp --list-tools");
    assert!(
        out.status.success(),
        "--list-tools failed (status {:?}): {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stderr.is_empty(),
        "--list-tools emitted unexpected stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("--list-tools output must be valid JSON")
}

fn gfm_slug(heading: &str) -> String {
    let cleaned = heading.trim().to_lowercase().replace('`', "");
    let mut buf = String::with_capacity(cleaned.len());
    for ch in cleaned.chars() {
        if ch.is_alphanumeric() || ch == '_' || ch == '-' || ch == ' ' {
            buf.push(ch);
        }
    }
    buf.replace(' ', "-")
}

fn collect_markdown_files(root: &Path) -> Vec<PathBuf> {
    let mut files = vec![
        root.join("README.md"),
        root.join("docs/TOOLS.md"),
        root.join("docs/ARCHITECTURE.md"),
        root.join("docs/CLIENTS.md"),
        root.join("docs/GUI_BRIDGE.md"),
        root.join("docs/SECURITY.md"),
    ];
    files.sort();
    files
}

fn parse_tool_sections(tools_md: &str) -> BTreeMap<String, String> {
    let mut sections: BTreeMap<String, String> = BTreeMap::new();
    let mut current: Option<(String, String)> = None;
    let mut in_fence = false;

    for line in tools_md.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
        }
        if !in_fence {
            if let Some(rest) = line.strip_prefix("### `")
                && let Some(name) = rest.strip_suffix('`')
                && !name.contains('`')
            {
                if let Some((prev_name, prev_body)) = current.take() {
                    let dup = sections.insert(prev_name.clone(), prev_body);
                    assert!(dup.is_none(), "duplicate tool heading in docs/TOOLS.md: `{prev_name}`");
                }
                current = Some((name.to_string(), String::new()));
                continue;
            }
            if line.starts_with("## ") || line.starts_with("### ") {
                if let Some((prev_name, prev_body)) = current.take() {
                    let dup = sections.insert(prev_name.clone(), prev_body);
                    assert!(dup.is_none(), "duplicate tool heading in docs/TOOLS.md: `{prev_name}`");
                }
                continue;
            }
        }
        if let Some((_, ref mut body)) = current {
            body.push_str(line);
            body.push('\n');
        }
    }
    if let Some((prev_name, prev_body)) = current.take() {
        let dup = sections.insert(prev_name.clone(), prev_body);
        assert!(dup.is_none(), "duplicate tool heading in docs/TOOLS.md: `{prev_name}`");
    }
    sections
}

fn extract_table_first_col_backticks(section: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut in_table = false;
    for line in section.lines() {
        if line.starts_with("| Parameter |") || line.starts_with("| Argument |") {
            in_table = true;
            continue;
        }
        if !in_table {
            continue;
        }
        if line.starts_with("|---") {
            continue;
        }
        if !line.starts_with('|') {
            in_table = false;
            continue;
        }
        if let Some(rest) = line.strip_prefix("| `")
            && let Some((name, _)) = rest.split_once('`')
        {
            out.insert(name.to_string());
        }
    }
    out
}

fn parse_prompt_sections(tools_md: &str) -> BTreeMap<String, String> {
    let mut sections: BTreeMap<String, String> = BTreeMap::new();
    let mut current: Option<(String, String)> = None;
    let mut in_fence = false;

    for line in tools_md.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
        }
        if !in_fence {
            if let Some(rest) = line.strip_prefix("#### Prompt `")
                && let Some(name) = rest.strip_suffix('`')
            {
                if let Some((prev_name, prev_body)) = current.take() {
                    let dup = sections.insert(prev_name.clone(), prev_body);
                    assert!(dup.is_none(), "duplicate prompt heading: `{prev_name}`");
                }
                current = Some((name.to_string(), String::new()));
                continue;
            }
            if line.starts_with("## ") || line.starts_with("### ") || line.starts_with("#### ") {
                if let Some((prev_name, prev_body)) = current.take() {
                    let dup = sections.insert(prev_name.clone(), prev_body);
                    assert!(dup.is_none(), "duplicate prompt heading: `{prev_name}`");
                }
                continue;
            }
        }
        if let Some((_, ref mut body)) = current {
            body.push_str(line);
            body.push('\n');
        }
    }
    if let Some((prev_name, prev_body)) = current.take() {
        let dup = sections.insert(prev_name.clone(), prev_body);
        assert!(dup.is_none(), "duplicate prompt heading: `{prev_name}`");
    }
    sections
}

#[test]
fn tools_md_matches_live_manifest_verbatim() {
    let manifest = load_live_manifest();
    let tools = manifest["tools"].as_array().expect("manifest.tools array");
    assert_eq!(manifest["tool_count"].as_u64(), Some(107));
    assert_eq!(tools.len(), 107, "expected exact count of 107 registered tools");

    let pc = &manifest["policy_counts"];
    assert_eq!(pc["read_only"].as_u64(), Some(64));
    assert_eq!(pc["session_lifecycle"].as_u64(), Some(4));
    assert_eq!(pc["conditional_mutating"].as_u64(), Some(3));
    assert_eq!(pc["mutating"].as_u64(), Some(36));

    let tools_md = fs::read_to_string(repo_root().join("docs/TOOLS.md"))
        .expect("docs/TOOLS.md must exist");
    let doc_sections = parse_tool_sections(&tools_md);

    let live_names: BTreeSet<String> = tools
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    let doc_names: BTreeSet<String> = doc_sections.keys().cloned().collect();

    let missing: Vec<&String> = live_names.difference(&doc_names).collect();
    let stale: Vec<&String> = doc_names.difference(&live_names).collect();
    assert!(
        missing.is_empty() && stale.is_empty(),
        "docs/TOOLS.md tool drift detected!\nmissing: {missing:?}\nstale: {stale:?}"
    );

    for tool in tools {
        let name = tool["name"].as_str().unwrap();
        let module = tool["module"].as_str().unwrap();
        let policy = tool["policy"].as_str().unwrap();
        let ann = &tool["annotations"];
        let body = &doc_sections[name];

        let expected_mod = format!("**Module**: `{module}`");
        assert!(
            body.contains(&expected_mod),
            "tool `{name}` missing module marker `{expected_mod}`"
        );
        let expected_pol = format!("**Policy**: `{policy}`");
        assert!(
            body.contains(&expected_pol),
            "tool `{name}` missing policy marker `{expected_pol}`"
        );
        for hint_key in ["readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"] {
            let val = ann[hint_key].as_bool().unwrap();
            let marker = format!("`{hint_key}={val}`");
            assert!(
                body.contains(&marker),
                "tool `{name}` missing annotation marker {marker}"
            );
        }

        let live_params: BTreeSet<String> = tool["inputSchema"]["properties"]
            .as_object()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        let doc_params = extract_table_first_col_backticks(body);
        assert_eq!(
            doc_params, live_params,
            "parameter table mismatch for tool `{name}`"
        );

        if live_params.is_empty() {
            assert!(
                body.contains("Parameters**: none"),
                "zero-arg tool `{name}` should note no parameters"
            );
        }
    }

    // Verify static resources (2)
    let statics = manifest["static_resources"]
        .as_array()
        .expect("static_resources");
    assert_eq!(statics.len(), 2);
    for r in statics {
        let uri = r["uri"].as_str().unwrap();
        assert!(
            tools_md.contains(&format!("`{uri}`")),
            "docs/TOOLS.md missing static resource `{uri}`"
        );
    }

    // Verify resource templates (11)
    let templates = manifest["resource_templates"]
        .as_array()
        .expect("resource_templates");
    assert_eq!(templates.len(), 11);
    for r in templates {
        let uri = r["uriTemplate"].as_str().unwrap();
        assert!(
            tools_md.contains(&format!("`{uri}`")),
            "docs/TOOLS.md missing resource template `{uri}`"
        );
    }

    // Verify prompts (8) + exact arguments
    let prompts = manifest["prompts"].as_array().expect("prompts");
    assert_eq!(prompts.len(), 8);
    let doc_prompts = parse_prompt_sections(&tools_md);
    let live_prompt_names: BTreeSet<String> = prompts
        .iter()
        .map(|p| p["name"].as_str().unwrap().to_string())
        .collect();
    let doc_prompt_names: BTreeSet<String> = doc_prompts.keys().cloned().collect();
    assert_eq!(
        doc_prompt_names, live_prompt_names,
        "docs/TOOLS.md prompt headings drift"
    );

    for p in prompts {
        let pname = p["name"].as_str().unwrap();
        let live_args: BTreeSet<String> = p["arguments"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["name"].as_str().unwrap().to_string())
            .collect();
        let doc_args = extract_table_first_col_backticks(&doc_prompts[pname]);
        assert_eq!(
            doc_args, live_args,
            "argument table mismatch for prompt `{pname}`"
        );
    }
}

#[test]
fn all_json_code_fences_in_docs_are_valid_json() {
    let root = repo_root();
    let mut total_blocks = 0usize;
    let mut clients_blocks = 0usize;

    for path in collect_markdown_files(&root) {
        let content = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        let mut in_json = false;
        let mut start_line = 0usize;
        let mut buf = String::new();

        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if !in_json {
                if trimmed == "```json" {
                    in_json = true;
                    start_line = idx + 1;
                    buf.clear();
                }
            } else if trimmed == "```" {
                in_json = false;
                total_blocks += 1;
                if path.ends_with("CLIENTS.md") {
                    clients_blocks += 1;
                }
                if let Err(e) = serde_json::from_str::<Value>(&buf) {
                    panic!(
                        "invalid JSON fenced block in {}:{} -> {e}\n{buf}",
                        path.display(),
                        start_line
                    );
                }
            } else {
                buf.push_str(line);
                buf.push('\n');
            }
        }
        assert!(
            !in_json,
            "unclosed ```json fence starting at {}:{}",
            path.display(),
            start_line
        );
    }

    // Also validate ```jsonl blocks line-by-line in README.md
    let readme = fs::read_to_string(root.join("README.md")).unwrap();
    let mut in_jsonl = false;
    for (idx, line) in readme.lines().enumerate() {
        let trimmed = line.trim();
        if !in_jsonl && trimmed == "```jsonl" {
            in_jsonl = true;
            continue;
        }
        if in_jsonl && trimmed == "```" {
            in_jsonl = false;
            continue;
        }
        if in_jsonl && !trimmed.is_empty() {
            serde_json::from_str::<Value>(trimmed).unwrap_or_else(|e| {
                panic!("invalid JSONL line in README.md:{} -> {e}", idx + 1)
            });
        }
    }

    assert!(total_blocks >= 20, "expected >= 20 JSON blocks, got {total_blocks}");
    assert!(
        clients_blocks >= 15,
        "expected >= 15 JSON client config blocks in docs/CLIENTS.md, got {clients_blocks}"
    );
}

#[test]
fn all_relative_markdown_links_and_anchors_resolve() {
    let root = repo_root();
    let files = collect_markdown_files(&root);

    // Precompute GFM slugs per file.
    let mut slugs_by_file: BTreeMap<PathBuf, BTreeSet<String>> = BTreeMap::new();
    for path in &files {
        let content = fs::read_to_string(path).unwrap();
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut slugs = BTreeSet::new();
        let mut in_fence = false;
        for line in content.lines() {
            if line.trim_start().starts_with("```") {
                in_fence = !in_fence;
                continue;
            }
            if in_fence {
                continue;
            }
            let hashes = line.bytes().take_while(|&b| b == b'#').count();
            if (1..=6).contains(&hashes) && line.as_bytes().get(hashes) == Some(&b' ') {
                let base = gfm_slug(&line[hashes + 1..]);
                let entry = counts.entry(base.clone()).or_insert(0);
                if *entry == 0 {
                    slugs.insert(base);
                } else {
                    slugs.insert(format!("{base}-{}", *entry));
                }
                *entry += 1;
            }
        }
        slugs_by_file.insert(fs::canonicalize(path).unwrap(), slugs);
    }

    let link_re = regex::Regex::new(r"\[[^\]\n]+\]\(([^)\s]+)\)").unwrap();
    let mut checked = 0usize;

    for path in &files {
        let content = fs::read_to_string(path).unwrap();
        let parent = path.parent().unwrap();
        let canon_self = fs::canonicalize(path).unwrap();
        let mut in_fence = false;

        for (idx, line) in content.lines().enumerate() {
            if line.trim_start().starts_with("```") {
                in_fence = !in_fence;
                continue;
            }
            if in_fence {
                continue;
            }
            for cap in link_re.captures_iter(line) {
                let target = cap.get(1).unwrap().as_str();
                if target.starts_with("http://")
                    || target.starts_with("https://")
                    || target.starts_with("mailto:")
                {
                    continue;
                }
                checked += 1;
                if let Some(anchor) = target.strip_prefix('#') {
                    assert!(
                        slugs_by_file[&canon_self].contains(anchor),
                        "broken in-file anchor `#{anchor}` at {}:{}",
                        path.display(),
                        idx + 1
                    );
                    continue;
                }
                let (rel_file, anchor_opt) = match target.split_once('#') {
                    Some((f, a)) => (f, Some(a)),
                    None => (target, None),
                };
                let resolved = parent.join(rel_file);
                assert!(
                    resolved.exists(),
                    "broken relative link `{target}` at {}:{} (resolved `{}`)",
                    path.display(),
                    idx + 1,
                    resolved.display()
                );
                if let Some(anchor) = anchor_opt
                    && let Ok(canon_target) = fs::canonicalize(&resolved)
                    && let Some(target_slugs) = slugs_by_file.get(&canon_target)
                {
                    assert!(
                        target_slugs.contains(anchor),
                        "broken cross-file anchor `{target}` at {}:{}",
                        path.display(),
                        idx + 1
                    );
                }
            }
        }
    }

    assert!(checked > 100, "expected >100 checked relative/anchor links, got {checked}");
}

#[test]
fn docs_contain_no_placeholders_or_ai_hype_slop() {
    let root = repo_root();
    let placeholder_re =
        regex::Regex::new(r"(?i)\b(TODO|FIXME|TBD|COMING\s+SOON|Lorem\s+ipsum)\b").unwrap();
    let hype_re = regex::Regex::new(
        r"(?i)\b(seamless|seamlessly|cutting-edge|game-changing|supercharge|delve|elevate|empowers|empowering|unlock|unlocking|leverage|leveraging)\b",
    )
    .unwrap();

    for path in collect_markdown_files(&root) {
        let content = fs::read_to_string(&path).unwrap();
        for (idx, line) in content.lines().enumerate() {
            if let Some(m) = placeholder_re.find(line) {
                panic!(
                    "placeholder marker `{}` in {}:{} -> {}",
                    m.as_str(),
                    path.display(),
                    idx + 1,
                    line
                );
            }
            if let Some(m) = hype_re.find(line) {
                panic!(
                    "disallowed hype word `{}` in {}:{} -> {}",
                    m.as_str(),
                    path.display(),
                    idx + 1,
                    line
                );
            }
        }
    }
}

#[test]
fn github_workflows_exist_and_are_well_formed() {
    let root = repo_root();
    for rel in [".github/workflows/ci.yml", ".github/workflows/release.yml"] {
        let path = root.join(rel);
        let text = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("missing workflow {rel}: {e}"));
        assert!(text.len() > 200, "workflow {rel} appears truncated");
        assert!(text.contains("name:"), "{rel} missing `name:`");
        assert!(text.contains("on:"), "{rel} missing `on:`");
        assert!(text.contains("jobs:"), "{rel} missing `jobs:`");
        assert!(
            !text.contains('\t'),
            "YAML workflow {rel} must not contain raw tab indentation"
        );
        assert!(
            text.contains("objdump -p"),
            "{rel} must retain Windows GNU PE import audit"
        );
        assert!(
            text.contains("WakeByAddress"),
            "{rel} must assert absence of KERNEL32!WakeByAddress* imports"
        );
    }
    let ci = fs::read_to_string(root.join(".github/workflows/ci.yml")).unwrap();
    assert!(ci.contains("cargo fmt"));
    assert!(ci.contains("cargo clippy"));
    assert!(ci.contains("docs_parity_suite"));

    let release = fs::read_to_string(root.join(".github/workflows/release.yml")).unwrap();
    assert!(release.contains("SHA256SUMS.txt"));
    assert!(release.contains("tools-manifest.json"));
    assert!(release.contains("--list-tools"));
}

#[test]
fn security_md_and_clients_md_cover_all_required_items() {
    let root = repo_root();
    let clients = fs::read_to_string(root.join("docs/CLIENTS.md")).unwrap();
    for client in [
        "Claude Desktop",
        "Claude Code",
        "Antigravity",
        "Cursor",
        "Windsurf",
        "VS Code",
        "Zed",
    ] {
        assert!(
            clients.contains(client),
            "docs/CLIENTS.md missing client section `{client}`"
        );
    }

    let bridge = fs::read_to_string(root.join("docs/GUI_BRIDGE.md")).unwrap();
    for method in [
        "status",
        "get_state",
        "open_binary",
        "jump_to_va",
        "set_view",
        "set_sidebar_tab",
        "set_drawer_tab",
        "select_function",
        "show_modal",
        "execute_console",
        "export_annotations",
        "import_annotations",
        "apply_patch",
        "save_project",
        "load_project",
    ] {
        assert!(
            bridge.contains(&format!("`{method}`")),
            "docs/GUI_BRIDGE.md missing bridge action `{method}`"
        );
    }

    let manifest = load_live_manifest();
    let security = fs::read_to_string(root.join("docs/SECURITY.md")).unwrap();
    for tool in manifest["tools"].as_array().unwrap() {
        let policy = tool["policy"].as_str().unwrap();
        if matches!(policy, "mutating" | "conditional_mutating" | "session_lifecycle") {
            let name = tool["name"].as_str().unwrap();
            assert!(
                security.contains(&format!("`{name}`")),
                "docs/SECURITY.md policy matrix missing `{name}` (`{policy}`)"
            );
        }
    }
}
