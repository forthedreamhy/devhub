//! Pure-Rust hierarchical module tree engine:
//! - Indented YAML-like parser (`parse_yaml_tree`) with zero external YAML crate dependencies
//! - Deterministic DFS tree ordering & JSON serialization (`fetch_all_modules_sorted`)
//! - Atomic `merge` / `replace` YAML import (`import_yaml_tree`)
//! - Subtree-aware rename, delete, and `.yml` export (`export_yaml`)

use std::collections::{HashMap, HashSet};

use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};

pub const PATH_SEP: &str = " / ";
const MAX_YAML_BYTES: usize = 64 * 1024;
pub const MAX_TREE_DEPTH: usize = 6;
const MAX_TREE_NODES: usize = 500;
const MAX_PATH_CHARS: usize = 100;
const MAX_DESC_CHARS: usize = 200;

#[derive(Debug, Clone)]
pub struct ModuleNode {
    pub id: i64,
    pub project_id: i64,
    pub parent_id: Option<i64>,
    pub sort_order: i64,
    pub name: String,
    pub label: String,
    pub depth: usize,
    pub description: String,
}

#[derive(Debug, Clone)]
pub struct ParsedModule {
    pub label: String,
    pub full_path: String,
    pub description: String,
    pub parent_index: Option<usize>,
    pub sort_order: i64,
    pub depth: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportMode {
    Merge,
    Replace,
}

#[derive(Debug, Clone)]
pub struct ImportSummary {
    pub created: usize,
    pub updated: usize,
    pub deleted: usize,
    pub total: usize,
}

#[derive(Debug)]
pub enum ModuleTreeError {
    BadRequest(String),
    NotFound(String),
    Conflict(String),
    Internal(String),
}

/// Extract leaf display label from a full module path (`"A / B / C"` -> `"C"`).
pub fn leaf_label(full_path: &str) -> String {
    full_path
        .rsplit(PATH_SEP)
        .next()
        .unwrap_or(full_path)
        .trim()
        .to_string()
}

/// Validate a single module segment (leaf name) before composing its full path.
pub fn validate_segment(raw: &str, line_hint: Option<usize>) -> Result<String, ModuleTreeError> {
    let trimmed = raw.trim();
    let prefix = line_hint.map(|n| format!("第 {n} 行")).unwrap_or_default();
    if trimmed.is_empty() {
        return Err(ModuleTreeError::BadRequest(format!(
            "{prefix}模块名称不能为空"
        )));
    }
    if trimmed.contains('/') {
        return Err(ModuleTreeError::BadRequest(format!(
            "{prefix}模块名称不能包含斜杠 /"
        )));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(ModuleTreeError::BadRequest(format!(
            "{prefix}模块名称不能包含控制字符"
        )));
    }
    if trimmed.chars().count() > MAX_PATH_CHARS {
        return Err(ModuleTreeError::BadRequest(format!(
            "{prefix}模块名称不得超过{MAX_PATH_CHARS}字"
        )));
    }
    Ok(trimmed.to_string())
}

fn unquote(raw: &str) -> String {
    let s = raw.trim();
    if s.len() >= 2 {
        if let Some(inner) = s.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
            return inner
                .replace("\\\"", "\"")
                .replace("\\\\", "\\")
                .trim()
                .to_string();
        }
        if let Some(inner) = s.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')) {
            return inner.replace("''", "'").trim().to_string();
        }
    }
    s.to_string()
}

/// Strip `# comment` when outside quotes and either at line start or preceded by whitespace.
fn strip_yaml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut prev_ws = true;
    let mut escaped = false;

    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            prev_ws = false;
            continue;
        }
        if in_double && ch == '\\' {
            escaped = true;
            prev_ws = false;
            continue;
        }
        if !in_double && ch == '\'' {
            in_single = !in_single;
            prev_ws = false;
            continue;
        }
        if !in_single && ch == '"' {
            in_double = !in_double;
            prev_ws = false;
            continue;
        }
        if !in_single && !in_double && ch == '#' && prev_ws {
            return &line[..idx];
        }
        prev_ws = ch.is_whitespace();
    }
    line
}

/// Split `key: value` on the first unquoted colon that is either at the end of the string
/// or followed by whitespace.
fn split_key_value(text: &str) -> Option<(&str, &str)> {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for (idx, ch) in text.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double && ch == '\\' {
            escaped = true;
            continue;
        }
        if !in_double && ch == '\'' {
            in_single = !in_single;
            continue;
        }
        if !in_single && ch == '"' {
            in_double = !in_double;
            continue;
        }
        if !in_single && !in_double && ch == ':' {
            let rest = &text[idx + 1..];
            if rest.is_empty() || rest.starts_with(char::is_whitespace) {
                return Some((&text[..idx], rest.trim()));
            }
        }
    }
    None
}

/// Parse inline flow sequence `[a, b, "c"]` into child labels.
fn parse_inline_list(raw: &str) -> Option<Vec<String>> {
    let inner = raw.trim().strip_prefix('[')?.strip_suffix(']')?.trim();
    if inner.is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for ch in inner.chars() {
        if escaped {
            buf.push(ch);
            escaped = false;
            continue;
        }
        if in_double && ch == '\\' {
            escaped = true;
            buf.push(ch);
            continue;
        }
        if !in_double && ch == '\'' {
            in_single = !in_single;
            buf.push(ch);
            continue;
        }
        if !in_single && ch == '"' {
            in_double = !in_double;
            buf.push(ch);
            continue;
        }
        if !in_single && !in_double && (ch == ',' || ch == '，') {
            let item = unquote(&buf);
            if !item.is_empty() {
                out.push(item);
            }
            buf.clear();
            continue;
        }
        buf.push(ch);
    }
    let last = unquote(&buf);
    if !last.is_empty() {
        out.push(last);
    }
    Some(out)
}

/// Parse an indented YAML-like hierarchical module definition into a flat DFS list.
///
/// Accepts:
/// - Nested mappings (`用户中心:\n  登录注册:\n  权限管理:\n    角色配置:`)
/// - Mixed mappings & `-` lists (`用户中心:\n  - 登录注册\n  - 权限管理:\n      - 角色配置`)
/// - Pure nested `-` lists (`- 用户中心\n  - 登录注册`)
/// - Inline flow arrays (`用户中心: [登录注册, 账号安全]`)
/// - Optional inline descriptions (`登录注册: 支持账号密码与短信登录`)
pub fn parse_yaml_tree(raw: &str) -> Result<Vec<ParsedModule>, ModuleTreeError> {
    if raw.len() > MAX_YAML_BYTES {
        return Err(ModuleTreeError::BadRequest(
            "模块 YAML 内容不能超过 64KB".to_string(),
        ));
    }

    let cleaned = raw
        .trim_start_matches('\u{feff}')
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    let mut nodes: Vec<ParsedModule> = Vec::new();
    // Stack entries: (raw_indent, is_dash, node_index)
    let mut stack: Vec<(usize, bool, usize)> = Vec::new();
    let mut sibling_counts: HashMap<Option<usize>, i64> = HashMap::new();
    let mut seen_paths: HashSet<String> = HashSet::new();

    for (zero_idx, orig_line) in cleaned.lines().enumerate() {
        let line_no = zero_idx + 1;
        // Normalize leading tabs to 2 spaces so tab-indented files parse predictably.
        let mut indent: usize = 0;
        let mut body_start: usize = 0;
        for (byte_idx, ch) in orig_line.char_indices() {
            match ch {
                ' ' => {
                    indent += 1;
                    body_start = byte_idx + 1;
                }
                '\t' => {
                    indent += 2;
                    body_start = byte_idx + 1;
                }
                _ => {
                    body_start = byte_idx;
                    break;
                }
            }
            if byte_idx + ch.len_utf8() == orig_line.len() {
                body_start = orig_line.len();
            }
        }

        let content = strip_yaml_comment(&orig_line[body_start..]).trim();
        if content.is_empty() || content == "---" || content == "..." {
            continue;
        }

        let (is_dash, rest) = if let Some(after) = content.strip_prefix('-') {
            if after.is_empty() {
                return Err(ModuleTreeError::BadRequest(format!(
                    "第 {line_no} 行列表项缺少模块名称"
                )));
            }
            if after.starts_with(char::is_whitespace) {
                (true, after.trim())
            } else {
                (false, content)
            }
        } else {
            (false, content)
        };

        let (raw_label, inline_desc, inline_children) = if let Some((k, v)) = split_key_value(rest)
        {
            let key = unquote(k);
            if v.is_empty() || matches!(v, "[]" | "{}" | "null" | "~") {
                (key, String::new(), Vec::new())
            } else if let Some(list) = parse_inline_list(v) {
                (key, String::new(), list)
            } else {
                (key, unquote(v), Vec::new())
            }
        } else {
            (unquote(rest), String::new(), Vec::new())
        };

        let label = validate_segment(&raw_label, Some(line_no))?;
        if inline_desc.chars().count() > MAX_DESC_CHARS {
            return Err(ModuleTreeError::BadRequest(format!(
                "第 {line_no} 行模块说明不能超过{MAX_DESC_CHARS}字"
            )));
        }

        // Resolve parent in stack; supports standard YAML `- item` at same column as `parent:`.
        while let Some(&(top_indent, top_dash, _)) = stack.last() {
            let is_child_of_top =
                indent > top_indent || (indent == top_indent && is_dash && !top_dash);
            if is_child_of_top {
                break;
            }
            stack.pop();
        }

        let parent_index = stack.last().map(|&(_, _, idx)| idx);
        let depth = parent_index.map(|p| nodes[p].depth + 1).unwrap_or(0);
        if depth >= MAX_TREE_DEPTH {
            return Err(ModuleTreeError::BadRequest(format!(
                "第 {line_no} 行模块层级过深，最多支持 {MAX_TREE_DEPTH} 级"
            )));
        }

        let full_path = match parent_index {
            Some(p) => format!("{}{}{}", nodes[p].full_path, PATH_SEP, label),
            None => label.clone(),
        };
        if full_path.chars().count() > MAX_PATH_CHARS {
            return Err(ModuleTreeError::BadRequest(format!(
                "第 {line_no} 行完整模块路径“{full_path}”超过{MAX_PATH_CHARS}字限制"
            )));
        }
        if !seen_paths.insert(full_path.clone()) {
            return Err(ModuleTreeError::BadRequest(format!(
                "第 {line_no} 行存在重复模块路径“{full_path}”"
            )));
        }
        if nodes.len() >= MAX_TREE_NODES {
            return Err(ModuleTreeError::BadRequest(format!(
                "单项目最多导入 {MAX_TREE_NODES} 个模块"
            )));
        }

        let order = {
            let cnt = sibling_counts.entry(parent_index).or_insert(0);
            *cnt += 1;
            *cnt
        };
        let node_idx = nodes.len();
        nodes.push(ParsedModule {
            label,
            full_path,
            description: inline_desc,
            parent_index,
            sort_order: order,
            depth,
        });
        stack.push((indent, is_dash, node_idx));

        // Attach inline `[a, b]` children if present.
        if !inline_children.is_empty() {
            let child_depth = depth + 1;
            if child_depth >= MAX_TREE_DEPTH {
                return Err(ModuleTreeError::BadRequest(format!(
                    "第 {line_no} 行子模块层级过深，最多支持 {MAX_TREE_DEPTH} 级"
                )));
            }
            for child_raw in inline_children {
                let child_label = validate_segment(&child_raw, Some(line_no))?;
                let child_path =
                    format!("{}{}{}", nodes[node_idx].full_path, PATH_SEP, child_label);
                if child_path.chars().count() > MAX_PATH_CHARS {
                    return Err(ModuleTreeError::BadRequest(format!(
                        "第 {line_no} 行完整模块路径“{child_path}”超过{MAX_PATH_CHARS}字限制"
                    )));
                }
                if !seen_paths.insert(child_path.clone()) {
                    return Err(ModuleTreeError::BadRequest(format!(
                        "第 {line_no} 行存在重复模块路径“{child_path}”"
                    )));
                }
                if nodes.len() >= MAX_TREE_NODES {
                    return Err(ModuleTreeError::BadRequest(format!(
                        "单项目最多导入 {MAX_TREE_NODES} 个模块"
                    )));
                }
                let child_order = {
                    let cnt = sibling_counts.entry(Some(node_idx)).or_insert(0);
                    *cnt += 1;
                    *cnt
                };
                nodes.push(ParsedModule {
                    label: child_label,
                    full_path: child_path,
                    description: String::new(),
                    parent_index: Some(node_idx),
                    sort_order: child_order,
                    depth: child_depth,
                });
            }
        }
    }

    if nodes.is_empty() {
        return Err(ModuleTreeError::BadRequest(
            "YAML 内容中未解析到任何有效模块".to_string(),
        ));
    }

    Ok(nodes)
}

#[derive(Debug, Clone)]
struct RawModuleRow {
    id: i64,
    project_id: i64,
    parent_id: Option<i64>,
    sort_order: i64,
    name: String,
    description: String,
}

fn sort_project_tree(rows: Vec<RawModuleRow>) -> Vec<ModuleNode> {
    let valid_ids: HashSet<i64> = rows.iter().map(|r| r.id).collect();
    let mut by_id: HashMap<i64, RawModuleRow> = HashMap::with_capacity(rows.len());
    let mut children: HashMap<Option<i64>, Vec<i64>> = HashMap::new();

    for r in rows {
        let normalized_parent = r
            .parent_id
            .filter(|pid| *pid != r.id && valid_ids.contains(pid));
        children.entry(normalized_parent).or_default().push(r.id);
        by_id.insert(r.id, r);
    }

    for list in children.values_mut() {
        list.sort_by_key(|id| {
            let row = &by_id[id];
            (row.sort_order, row.id)
        });
    }

    let mut out = Vec::with_capacity(by_id.len());
    let mut visited = HashSet::with_capacity(by_id.len());

    fn dfs(
        parent: Option<i64>,
        depth: usize,
        children: &HashMap<Option<i64>, Vec<i64>>,
        by_id: &HashMap<i64, RawModuleRow>,
        visited: &mut HashSet<i64>,
        out: &mut Vec<ModuleNode>,
    ) {
        if let Some(ids) = children.get(&parent) {
            for &id in ids {
                if !visited.insert(id) {
                    continue;
                }
                let r = &by_id[&id];
                let label = leaf_label(&r.name);
                out.push(ModuleNode {
                    id: r.id,
                    project_id: r.project_id,
                    parent_id: parent,
                    sort_order: r.sort_order,
                    name: r.name.clone(),
                    label,
                    depth,
                    description: r.description.clone(),
                });
                dfs(Some(id), depth + 1, children, by_id, visited, out);
            }
        }
    }

    dfs(None, 0, &children, &by_id, &mut visited, &mut out);

    // Fallback for any disconnected cycle nodes so nothing is ever lost.
    if visited.len() < by_id.len() {
        let mut leftovers: Vec<i64> = by_id
            .keys()
            .copied()
            .filter(|id| !visited.contains(id))
            .collect();
        leftovers.sort();
        for id in leftovers {
            if visited.insert(id) {
                let r = &by_id[&id];
                out.push(ModuleNode {
                    id: r.id,
                    project_id: r.project_id,
                    parent_id: None,
                    sort_order: r.sort_order,
                    name: r.name.clone(),
                    label: leaf_label(&r.name),
                    depth: 0,
                    description: r.description.clone(),
                });
                dfs(Some(id), 1, &children, &by_id, &mut visited, &mut out);
            }
        }
    }

    out
}

pub fn module_to_json(m: &ModuleNode) -> Value {
    json!({
        "id": m.id,
        "project_id": m.project_id,
        "parent_id": m.parent_id,
        "sort_order": m.sort_order,
        "name": m.name,
        "label": m.label,
        "depth": m.depth,
        "description": m.description,
    })
}

/// Fetch all modules across all projects in deterministic per-project DFS tree order.
pub fn fetch_all_modules_sorted(conn: &Connection) -> rusqlite::Result<Vec<Value>> {
    let mut stmt = conn.prepare_cached(
        "SELECT id, project_id, parent_id, sort_order, name, description \
         FROM modules ORDER BY project_id, sort_order, id",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(RawModuleRow {
                id: r.get(0)?,
                project_id: r.get(1)?,
                parent_id: r.get(2)?,
                sort_order: r.get(3)?,
                name: r.get(4)?,
                description: r.get(5)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut project_order: Vec<i64> = Vec::new();
    let mut by_project: HashMap<i64, Vec<RawModuleRow>> = HashMap::new();
    for row in rows {
        if !by_project.contains_key(&row.project_id) {
            project_order.push(row.project_id);
        }
        by_project.entry(row.project_id).or_default().push(row);
    }

    let mut out = Vec::new();
    for pid in project_order {
        if let Some(group) = by_project.remove(&pid) {
            for node in sort_project_tree(group) {
                out.push(module_to_json(&node));
            }
        }
    }
    Ok(out)
}

/// Fetch one project's module tree in deterministic DFS order.
pub fn fetch_project_modules_sorted(
    conn: &Connection,
    project_id: i64,
) -> rusqlite::Result<Vec<ModuleNode>> {
    let mut stmt = conn.prepare_cached(
        "SELECT id, project_id, parent_id, sort_order, name, description \
         FROM modules WHERE project_id=?1 ORDER BY sort_order, id",
    )?;
    let rows = stmt
        .query_map(params![project_id], |r| {
            Ok(RawModuleRow {
                id: r.get(0)?,
                project_id: r.get(1)?,
                parent_id: r.get(2)?,
                sort_order: r.get(3)?,
                name: r.get(4)?,
                description: r.get(5)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(sort_project_tree(rows))
}

fn quote_yaml_scalar(value: &str) -> String {
    let needs_quote = value.is_empty()
        || value.contains(':')
        || value.contains('#')
        || value.contains('"')
        || value.contains('\'')
        || value.starts_with('-')
        || value.starts_with('[')
        || value.starts_with('{')
        || value.trim() != value;
    if needs_quote {
        let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        value.to_string()
    }
}

/// Export a project's module hierarchy to clean, round-trip-safe YAML text.
pub fn export_yaml(project_name: &str, nodes: &[ModuleNode]) -> String {
    let mut out = format!("# DevHub 模块配置 - {project_name}\n");
    if nodes.is_empty() {
        out.push_str("# 当前项目暂无模块，可按如下格式编辑后导入：\n# 用户中心:\n#   - 登录注册\n#   - 权限管理:\n#       - 角色配置\n");
        return out;
    }

    let has_children: HashSet<i64> = nodes.iter().filter_map(|n| n.parent_id).collect();
    for node in nodes {
        let indent = "  ".repeat(node.depth);
        let label = quote_yaml_scalar(&node.label);
        let is_parent = has_children.contains(&node.id);
        let desc = node.description.trim();

        if node.depth == 0 {
            if !desc.is_empty() {
                out.push_str(&format!("{label}: {}\n", quote_yaml_scalar(desc)));
            } else {
                out.push_str(&format!("{label}:\n"));
            }
        } else if !desc.is_empty() {
            out.push_str(&format!("{indent}- {label}: {}\n", quote_yaml_scalar(desc)));
        } else if is_parent {
            out.push_str(&format!("{indent}- {label}:\n"));
        } else {
            out.push_str(&format!("{indent}- {label}\n"));
        }
    }
    out
}

/// Import a parsed YAML module tree into `project_id` inside an active SQLite transaction.
///
/// Existing modules matching the same full path keep their database `id`, preserving all
/// linked tasks and defects.
pub fn import_yaml_tree(
    conn: &Connection,
    project_id: i64,
    yaml_text: &str,
    mode: ImportMode,
) -> Result<ImportSummary, ModuleTreeError> {
    let exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM projects WHERE id=?1",
            params![project_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| ModuleTreeError::Internal(e.to_string()))?;
    if exists.is_none() {
        return Err(ModuleTreeError::NotFound("项目不存在".to_string()));
    }

    let parsed = parse_yaml_tree(yaml_text)?;

    let mut existing_by_name: HashMap<String, (i64, String)> = HashMap::new();
    {
        let mut stmt = conn
            .prepare("SELECT id, name, description FROM modules WHERE project_id=?1")
            .map_err(|e| ModuleTreeError::Internal(e.to_string()))?;
        let mut rows = stmt
            .query(params![project_id])
            .map_err(|e| ModuleTreeError::Internal(e.to_string()))?;
        while let Some(r) = rows
            .next()
            .map_err(|e| ModuleTreeError::Internal(e.to_string()))?
        {
            let id: i64 = r
                .get(0)
                .map_err(|e| ModuleTreeError::Internal(e.to_string()))?;
            let name: String = r
                .get(1)
                .map_err(|e| ModuleTreeError::Internal(e.to_string()))?;
            let desc: String = r
                .get(2)
                .map_err(|e| ModuleTreeError::Internal(e.to_string()))?;
            existing_by_name.insert(name, (id, desc));
        }
    }

    let mut db_ids: Vec<i64> = Vec::with_capacity(parsed.len());
    let mut kept_ids: HashSet<i64> = HashSet::with_capacity(parsed.len());
    let mut created = 0usize;
    let mut updated = 0usize;

    for node in &parsed {
        let parent_db_id = node.parent_index.map(|p| db_ids[p]);
        if let Some((existing_id, existing_desc)) = existing_by_name.get(&node.full_path) {
            let final_desc = if node.description.is_empty() {
                existing_desc.as_str()
            } else {
                node.description.as_str()
            };
            conn.execute(
                "UPDATE modules SET parent_id=?1, sort_order=?2, description=?3 WHERE id=?4",
                params![parent_db_id, node.sort_order, final_desc, existing_id],
            )
            .map_err(|e| ModuleTreeError::Internal(e.to_string()))?;
            db_ids.push(*existing_id);
            kept_ids.insert(*existing_id);
            updated += 1;
        } else {
            conn.execute(
                "INSERT INTO modules(project_id, name, description, parent_id, sort_order) \
                 VALUES(?1, ?2, ?3, ?4, ?5)",
                params![
                    project_id,
                    node.full_path,
                    node.description,
                    parent_db_id,
                    node.sort_order
                ],
            )
            .map_err(|e| ModuleTreeError::Internal(e.to_string()))?;
            let new_id = conn.last_insert_rowid();
            db_ids.push(new_id);
            kept_ids.insert(new_id);
            created += 1;
        }
    }

    let mut deleted = 0usize;
    if mode == ImportMode::Replace {
        let to_delete: Vec<i64> = existing_by_name
            .values()
            .map(|(id, _)| *id)
            .filter(|id| !kept_ids.contains(id))
            .collect();
        for id in to_delete {
            conn.execute("DELETE FROM modules WHERE id=?1", params![id])
                .map_err(|e| ModuleTreeError::Internal(e.to_string()))?;
            deleted += 1;
        }
    }

    Ok(ImportSummary {
        created,
        updated,
        deleted,
        total: parsed.len(),
    })
}

/// Compute the ancestor depth of a parent module inside `project_id` (`0` for root parent).
pub fn module_depth(
    conn: &Connection,
    project_id: i64,
    module_id: i64,
) -> Result<usize, ModuleTreeError> {
    let mut depth = 0usize;
    let mut current = Some(module_id);
    let mut seen = HashSet::new();

    while let Some(cid) = current {
        if !seen.insert(cid) {
            break;
        }
        let parent: Option<Option<i64>> = conn
            .query_row(
                "SELECT parent_id FROM modules WHERE id=?1 AND project_id=?2",
                params![cid, project_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| ModuleTreeError::Internal(e.to_string()))?;
        match parent {
            Some(Some(pid)) => {
                depth += 1;
                current = Some(pid);
            }
            Some(None) => break,
            None => {
                return Err(ModuleTreeError::BadRequest(
                    "上级模块不属于该项目".to_string(),
                ))
            }
        }
    }
    Ok(depth)
}

/// Collect a module and all of its descendant IDs (BFS) inside `project_id`.
pub fn collect_subtree_ids(
    conn: &Connection,
    project_id: i64,
    root_id: i64,
) -> rusqlite::Result<Vec<i64>> {
    let mut stmt = conn.prepare_cached("SELECT id, parent_id FROM modules WHERE project_id=?1")?;
    let rows = stmt
        .query_map(params![project_id], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, Option<i64>>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut by_parent: HashMap<i64, Vec<i64>> = HashMap::new();
    for (id, parent) in rows {
        if let Some(pid) = parent {
            by_parent.entry(pid).or_default().push(id);
        }
    }

    let mut result = vec![root_id];
    let mut seen = HashSet::from([root_id]);
    let mut cursor = 0usize;
    while cursor < result.len() {
        let cid = result[cursor];
        cursor += 1;
        if let Some(kids) = by_parent.get(&cid) {
            for &k in kids {
                if seen.insert(k) {
                    result.push(k);
                }
            }
        }
    }
    Ok(result)
}

/// Rename a module (changing its leaf segment and optionally moving `parent_id`),
/// atomically updating full path prefixes for every descendant module.
pub fn update_module_node(
    conn: &Connection,
    module_id: i64,
    raw_name: &str,
    description: &str,
    new_parent: Option<Option<i64>>,
) -> Result<(), ModuleTreeError> {
    let current: Option<(i64, String, Option<i64>)> = conn
        .query_row(
            "SELECT project_id, name, parent_id FROM modules WHERE id=?1",
            params![module_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| ModuleTreeError::Internal(e.to_string()))?;
    let Some((project_id, old_name, old_parent)) = current else {
        return Err(ModuleTreeError::NotFound("模块不存在".to_string()));
    };

    let segment = validate_segment(raw_name, None)?;
    if description.chars().count() > MAX_DESC_CHARS {
        return Err(ModuleTreeError::BadRequest(format!(
            "模块说明不得超过{MAX_DESC_CHARS}字"
        )));
    }

    let target_parent = new_parent.unwrap_or(old_parent);
    let subtree = collect_subtree_ids(conn, project_id, module_id)
        .map_err(|e| ModuleTreeError::Internal(e.to_string()))?;

    let new_full_name = if let Some(pid) = target_parent {
        if subtree.contains(&pid) {
            return Err(ModuleTreeError::BadRequest(
                "不能将模块移动到自身或子模块下".to_string(),
            ));
        }
        let parent_name: Option<String> = conn
            .query_row(
                "SELECT name FROM modules WHERE id=?1 AND project_id=?2",
                params![pid, project_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| ModuleTreeError::Internal(e.to_string()))?;
        let Some(pname) = parent_name else {
            return Err(ModuleTreeError::BadRequest(
                "上级模块不属于该项目".to_string(),
            ));
        };
        let parent_depth = module_depth(conn, project_id, pid)?;
        if parent_depth + 1 >= MAX_TREE_DEPTH {
            return Err(ModuleTreeError::BadRequest(format!(
                "模块层级最多支持 {MAX_TREE_DEPTH} 级"
            )));
        }
        format!("{pname}{PATH_SEP}{segment}")
    } else {
        segment
    };

    if new_full_name.chars().count() > MAX_PATH_CHARS {
        return Err(ModuleTreeError::BadRequest(format!(
            "完整模块路径不得超过{MAX_PATH_CHARS}字"
        )));
    }

    // Pre-validate all descendant paths when path changes.
    let mut updates: Vec<(i64, String)> = Vec::new();
    if new_full_name != old_name {
        let old_prefix = format!("{old_name}{PATH_SEP}");
        for &cid in &subtree[1..] {
            let child_name: String = conn
                .query_row("SELECT name FROM modules WHERE id=?1", params![cid], |r| {
                    r.get(0)
                })
                .map_err(|e| ModuleTreeError::Internal(e.to_string()))?;
            if let Some(suffix) = child_name.strip_prefix(&old_prefix) {
                let updated_path = format!("{new_full_name}{PATH_SEP}{suffix}");
                if updated_path.chars().count() > MAX_PATH_CHARS {
                    return Err(ModuleTreeError::BadRequest(format!(
                        "子模块路径“{updated_path}”超过{MAX_PATH_CHARS}字限制"
                    )));
                }
                updates.push((cid, updated_path));
            }
        }
    }

    conn.execute(
        "UPDATE modules SET name=?1, description=?2, parent_id=?3 WHERE id=?4",
        params![new_full_name, description, target_parent, module_id],
    )
    .map_err(|e| {
        if matches!(
            e,
            rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error {
                    code: rusqlite::ErrorCode::ConstraintViolation,
                    ..
                },
                _
            )
        ) {
            ModuleTreeError::Conflict("同一项目中模块名称不能重复".to_string())
        } else {
            ModuleTreeError::Internal(e.to_string())
        }
    })?;

    for (cid, updated_path) in updates {
        conn.execute(
            "UPDATE modules SET name=?1 WHERE id=?2",
            params![updated_path, cid],
        )
        .map_err(|e| {
            if matches!(
                e,
                rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error {
                        code: rusqlite::ErrorCode::ConstraintViolation,
                        ..
                    },
                    _
                )
            ) {
                ModuleTreeError::Conflict("同一项目中模块名称不能重复".to_string())
            } else {
                ModuleTreeError::Internal(e.to_string())
            }
        })?;
    }

    Ok(())
}
