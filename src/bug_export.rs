//! Pure-Rust OOXML `.xlsx` exporter for defect tracking lists.
//!
//! Reuses the same zero-external-tool OOXML writing primitives as [`crate::weekly_export`]:
//! `inlineStr` cells (formula-injection safe), `_xHHHH_` escaping, lossless long-text chunking
//! (`max_lines = 18`, `ht <= 409`), frozen header row & ID column, and print area configuration.

use std::collections::{HashMap, HashSet};
use std::io::{Cursor, Write};

use quick_xml::events::{BytesDecl, BytesText, Event};
use quick_xml::Writer;
use rusqlite::{params_from_iter, Connection};
use serde_json::{Map, Value};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::weekly_export::{
    cached_styles_xml, chunks, column, escape_ooxml_cell_text, write_empty_elem, write_end_elem,
    write_start_elem, ExportError, NS,
};

const PACKAGE_NS: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
const MAX_EXPORT_BUGS: usize = 5000;

#[derive(Debug, Clone)]
pub struct BugExportRow {
    pub id: i64,
    pub project_name: String,
    pub module_name: String,
    pub title: String,
    pub description: String,
    pub severity: String,
    pub status: String,
    pub developers: String,
    pub testers: String,
    pub resolution: String,
    pub image_count: i64,
    pub due_date: String,
    pub created_at: String,
    pub updated_at: String,
}

fn parse_optional_positive_id(val: Option<&Value>) -> Result<Option<i64>, ExportError> {
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.trim().is_empty() => Ok(None),
        Some(Value::String(s)) => s
            .trim()
            .parse::<i64>()
            .ok()
            .filter(|&n| n > 0)
            .map(Some)
            .ok_or_else(|| ExportError::BadRequest("缺陷导出筛选参数无效".to_string())),
        Some(Value::Number(n)) => n
            .as_i64()
            .filter(|&v| v > 0)
            .map(Some)
            .ok_or_else(|| ExportError::BadRequest("缺陷导出筛选参数无效".to_string())),
        Some(_) => Err(ExportError::BadRequest("缺陷导出筛选参数无效".to_string())),
    }
}

/// Snapshot defects matching either explicit `bug_ids` (from the active filtered UI table)
/// or optional filter criteria (`project_id`, `status`, `severity`, `query`, `mine`).
pub fn snapshot(
    db: &Connection,
    body: &Map<String, Value>,
    current_user_id: i64,
) -> Result<Vec<BugExportRow>, ExportError> {
    let explicit_ids: Option<Vec<i64>> = if let Some(raw_ids) = body.get("bug_ids") {
        let Some(arr) = raw_ids.as_array() else {
            return Err(ExportError::BadRequest(
                "请选择有效的缺陷列表进行导出".to_string(),
            ));
        };
        if arr.is_empty() {
            return Err(ExportError::BadRequest("当前没有可导出的缺陷".to_string()));
        }
        if arr.len() > MAX_EXPORT_BUGS {
            return Err(ExportError::BadRequest(format!(
                "单次最多导出 {MAX_EXPORT_BUGS} 条缺陷"
            )));
        }
        let mut seen = HashSet::with_capacity(arr.len());
        let mut ids = Vec::with_capacity(arr.len());
        for item in arr {
            let Some(id) = item.as_i64().filter(|&v| v > 0) else {
                return Err(ExportError::BadRequest(
                    "请选择有效的缺陷列表进行导出".to_string(),
                ));
            };
            if seen.insert(id) {
                ids.push(id);
            }
        }
        Some(ids)
    } else {
        None
    };

    let project_filter = parse_optional_positive_id(body.get("project_id"))?;
    let status_filter = body
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let severity_filter = body
        .get("severity")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let query_filter = body
        .get("query")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_lowercase();
    let mine_only = body.get("mine").and_then(Value::as_bool).unwrap_or(false);

    // Query 1: Fetch candidate bug rows with project & module names.
    struct RawBug {
        id: i64,
        project_id: i64,
        project_name: String,
        module_name: String,
        title: String,
        description: String,
        severity: String,
        status: String,
        resolution: String,
        due_date: Option<String>,
        created_by: i64,
        created_at: String,
        updated_at: String,
    }

    let raw_bugs: Vec<RawBug> = if let Some(ref ids) = explicit_ids {
        let placeholders = vec!["?"; ids.len()].join(",");
        let sql = format!(
            "SELECT b.id, b.project_id, COALESCE(p.name, '—'), COALESCE(m.name, '未指定模块'), \
                    b.title, b.description, b.severity, b.status, b.resolution, b.due_date, \
                    b.created_by, b.created_at, b.updated_at \
             FROM bugs b \
             LEFT JOIN projects p ON p.id=b.project_id \
             LEFT JOIN modules m ON m.id=b.module_id \
             WHERE b.id IN ({placeholders}) \
             ORDER BY b.updated_at DESC, b.id DESC"
        );
        let mut stmt = db
            .prepare(&sql)
            .map_err(|e| ExportError::Internal(e.to_string()))?;
        let rows = stmt
            .query_map(params_from_iter(ids.iter()), |r| {
                Ok(RawBug {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    project_name: r.get(2)?,
                    module_name: r.get(3)?,
                    title: r.get(4)?,
                    description: r.get(5)?,
                    severity: r.get(6)?,
                    status: r.get(7)?,
                    resolution: r.get(8)?,
                    due_date: r.get(9)?,
                    created_by: r.get(10)?,
                    created_at: r.get(11)?,
                    updated_at: r.get(12)?,
                })
            })
            .map_err(|e| ExportError::Internal(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| ExportError::Internal(e.to_string()))?;
        rows
    } else {
        let mut stmt = db
            .prepare_cached(
                "SELECT b.id, b.project_id, COALESCE(p.name, '—'), COALESCE(m.name, '未指定模块'), \
                        b.title, b.description, b.severity, b.status, b.resolution, b.due_date, \
                        b.created_by, b.created_at, b.updated_at \
                 FROM bugs b \
                 LEFT JOIN projects p ON p.id=b.project_id \
                 LEFT JOIN modules m ON m.id=b.module_id \
                 ORDER BY b.updated_at DESC, b.id DESC \
                 LIMIT 5000",
            )
            .map_err(|e| ExportError::Internal(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(RawBug {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    project_name: r.get(2)?,
                    module_name: r.get(3)?,
                    title: r.get(4)?,
                    description: r.get(5)?,
                    severity: r.get(6)?,
                    status: r.get(7)?,
                    resolution: r.get(8)?,
                    due_date: r.get(9)?,
                    created_by: r.get(10)?,
                    created_at: r.get(11)?,
                    updated_at: r.get(12)?,
                })
            })
            .map_err(|e| ExportError::Internal(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| ExportError::Internal(e.to_string()))?;
        rows
    };

    if raw_bugs.is_empty() {
        return Err(ExportError::BadRequest("当前没有可导出的缺陷".to_string()));
    }

    // Query 2: Batch-fetch assignees for all candidate bugs.
    let bug_ids: Vec<i64> = raw_bugs.iter().map(|b| b.id).collect();
    let placeholders = vec!["?"; bug_ids.len()].join(",");
    let assignees_sql = format!(
        "SELECT a.bug_id, u.id, u.name, a.role \
         FROM bug_assignees a JOIN users u ON u.id=a.user_id \
         WHERE a.bug_id IN ({placeholders}) AND u.deleted_at IS NULL \
           AND (a.role='tester' OR EXISTS(SELECT 1 FROM user_roles r WHERE r.user_id=u.id AND r.role='dev')) \
         ORDER BY a.bug_id, u.id"
    );
    let mut devs_map: HashMap<i64, Vec<(i64, String)>> = HashMap::new();
    let mut testers_map: HashMap<i64, Vec<(i64, String)>> = HashMap::new();
    {
        let mut stmt = db
            .prepare(&assignees_sql)
            .map_err(|e| ExportError::Internal(e.to_string()))?;
        let mut rows = stmt
            .query(params_from_iter(bug_ids.iter()))
            .map_err(|e| ExportError::Internal(e.to_string()))?;
        while let Some(r) = rows
            .next()
            .map_err(|e| ExportError::Internal(e.to_string()))?
        {
            let bid: i64 = r.get(0).map_err(|e| ExportError::Internal(e.to_string()))?;
            let uid: i64 = r.get(1).map_err(|e| ExportError::Internal(e.to_string()))?;
            let name: String = r.get(2).map_err(|e| ExportError::Internal(e.to_string()))?;
            let role: String = r.get(3).map_err(|e| ExportError::Internal(e.to_string()))?;
            if role == "developer" {
                devs_map.entry(bid).or_default().push((uid, name));
            } else {
                testers_map.entry(bid).or_default().push((uid, name));
            }
        }
    }

    // Query 3: Batch-fetch image counts.
    let img_sql = format!(
        "SELECT bug_id, COUNT(*) FROM bug_images WHERE bug_id IN ({placeholders}) GROUP BY bug_id"
    );
    let mut img_counts: HashMap<i64, i64> = HashMap::new();
    {
        let mut stmt = db
            .prepare(&img_sql)
            .map_err(|e| ExportError::Internal(e.to_string()))?;
        let mut rows = stmt
            .query(params_from_iter(bug_ids.iter()))
            .map_err(|e| ExportError::Internal(e.to_string()))?;
        while let Some(r) = rows
            .next()
            .map_err(|e| ExportError::Internal(e.to_string()))?
        {
            let bid: i64 = r.get(0).map_err(|e| ExportError::Internal(e.to_string()))?;
            let cnt: i64 = r.get(1).map_err(|e| ExportError::Internal(e.to_string()))?;
            img_counts.insert(bid, cnt);
        }
    }

    let mut result = Vec::with_capacity(raw_bugs.len());
    for b in raw_bugs {
        let devs = devs_map.remove(&b.id).unwrap_or_default();
        let testers = testers_map.remove(&b.id).unwrap_or_default();
        if explicit_ids.is_none() {
            if let Some(pid) = project_filter {
                if b.project_id != pid {
                    continue;
                }
            }
            if !status_filter.is_empty() {
                if status_filter == "open" {
                    if matches!(b.status.as_str(), "已关闭" | "已驳回") {
                        continue;
                    }
                } else if b.status != status_filter {
                    continue;
                }
            }
            if !severity_filter.is_empty() && b.severity != severity_filter {
                continue;
            }
            if mine_only {
                let related = b.created_by == current_user_id
                    || devs.iter().any(|(uid, _)| *uid == current_user_id)
                    || testers.iter().any(|(uid, _)| *uid == current_user_id);
                if !related {
                    continue;
                }
            }
            if !query_filter.is_empty() {
                let bug_code = format!("bug-{:04}", b.id);
                let mut hay = format!(
                    "{bug_code} {} {} {} {} {}",
                    b.title, b.description, b.resolution, b.project_name, b.module_name
                );
                for (_, n) in devs.iter().chain(testers.iter()) {
                    hay.push(' ');
                    hay.push_str(n);
                }
                if !hay.to_lowercase().contains(&query_filter) {
                    continue;
                }
            }
        }

        let dev_names = if devs.is_empty() {
            "未分配".to_string()
        } else {
            devs.into_iter()
                .map(|(_, n)| n)
                .collect::<Vec<_>>()
                .join("、")
        };
        let tester_names = if testers.is_empty() {
            "未分配".to_string()
        } else {
            testers
                .into_iter()
                .map(|(_, n)| n)
                .collect::<Vec<_>>()
                .join("、")
        };

        result.push(BugExportRow {
            id: b.id,
            project_name: b.project_name,
            module_name: b.module_name,
            title: b.title,
            description: b.description,
            severity: b.severity,
            status: b.status,
            developers: dev_names,
            testers: tester_names,
            resolution: b.resolution,
            image_count: *img_counts.get(&b.id).unwrap_or(&0),
            due_date: b.due_date.unwrap_or_else(|| "未排期".to_string()),
            created_at: b.created_at.replace('T', " "),
            updated_at: b.updated_at.replace('T', " "),
        });
    }

    if result.is_empty() {
        return Err(ExportError::BadRequest("当前没有可导出的缺陷".to_string()));
    }
    Ok(result)
}

/// Build an OOXML `.xlsx` workbook from defect rows.
pub fn build(rows: &[BugExportRow]) -> Result<Vec<u8>, ExportError> {
    if rows.is_empty() {
        return Err(ExportError::BadRequest("当前没有可导出的缺陷".to_string()));
    }

    let columns: [(&str, usize); 14] = [
        ("编号", 14),
        ("所属项目", 18),
        ("所属模块", 16),
        ("缺陷标题", 32),
        ("复现步骤 / 说明", 42),
        ("程度", 10),
        ("状态", 12),
        ("研发人员", 18),
        ("新建人 / 验证人", 18),
        ("最新处理说明", 36),
        ("附件图片", 11),
        ("预计完成", 14),
        ("创建时间", 20),
        ("更新时间", 20),
    ];

    let mut sheet = Writer::new(Vec::new());
    sheet
        .write_event(Event::Decl(BytesDecl::new("1.0", Some("utf-8"), None)))
        .map_err(|e| ExportError::Internal(e.to_string()))?;
    write_start_elem(&mut sheet, "worksheet", &[("xmlns", NS)]).map_err(ExportError::Internal)?;

    write_start_elem(&mut sheet, "sheetViews", &[]).map_err(ExportError::Internal)?;
    write_start_elem(
        &mut sheet,
        "sheetView",
        &[
            ("workbookViewId", "0"),
            ("showGridLines", "1"),
            ("zoomScale", "90"),
        ],
    )
    .map_err(ExportError::Internal)?;
    write_empty_elem(
        &mut sheet,
        "pane",
        &[
            ("xSplit", "1"),
            ("ySplit", "1"),
            ("topLeftCell", "B2"),
            ("activePane", "bottomRight"),
            ("state", "frozen"),
        ],
    )
    .map_err(ExportError::Internal)?;
    write_empty_elem(
        &mut sheet,
        "selection",
        &[
            ("pane", "bottomRight"),
            ("activeCell", "B2"),
            ("sqref", "B2"),
        ],
    )
    .map_err(ExportError::Internal)?;
    write_end_elem(&mut sheet, "sheetView").map_err(ExportError::Internal)?;
    write_end_elem(&mut sheet, "sheetViews").map_err(ExportError::Internal)?;

    write_empty_elem(&mut sheet, "sheetFormatPr", &[("defaultRowHeight", "24")])
        .map_err(ExportError::Internal)?;

    write_start_elem(&mut sheet, "cols", &[]).map_err(ExportError::Internal)?;
    for (idx, (_, width)) in columns.iter().enumerate() {
        let col_idx = (idx + 1).to_string();
        let width_str = width.to_string();
        write_empty_elem(
            &mut sheet,
            "col",
            &[
                ("min", col_idx.as_str()),
                ("max", col_idx.as_str()),
                ("width", width_str.as_str()),
                ("customWidth", "1"),
            ],
        )
        .map_err(ExportError::Internal)?;
    }
    write_end_elem(&mut sheet, "cols").map_err(ExportError::Internal)?;

    write_start_elem(&mut sheet, "sheetData", &[]).map_err(ExportError::Internal)?;
    let mut row_number: usize = 0;

    let write_row = |writer: &mut Writer<Vec<u8>>,
                     row_num: &mut usize,
                     values: &[String],
                     height: usize,
                     style: usize|
     -> Result<(), ExportError> {
        *row_num += 1;
        let r_str = row_num.to_string();
        let ht_str = height.to_string();
        write_start_elem(
            writer,
            "row",
            &[
                ("r", r_str.as_str()),
                ("ht", ht_str.as_str()),
                ("customHeight", "1"),
            ],
        )
        .map_err(ExportError::Internal)?;

        for (idx, value) in values.iter().enumerate() {
            let col = idx + 1;
            let cell_ref = format!("{}{}", column(col), *row_num);
            let cell_style = if *row_num == 1 {
                1
            } else if col == 1 {
                4
            } else {
                style
            };
            let s_str = cell_style.to_string();
            write_start_elem(
                writer,
                "c",
                &[
                    ("r", cell_ref.as_str()),
                    ("s", s_str.as_str()),
                    ("t", "inlineStr"),
                ],
            )
            .map_err(ExportError::Internal)?;
            write_start_elem(writer, "is", &[]).map_err(ExportError::Internal)?;
            write_start_elem(writer, "t", &[("xml:space", "preserve")])
                .map_err(ExportError::Internal)?;
            let escaped = escape_ooxml_cell_text(value);
            writer
                .write_event(Event::Text(BytesText::new(&escaped)))
                .map_err(|e| ExportError::Internal(e.to_string()))?;
            write_end_elem(writer, "t").map_err(ExportError::Internal)?;
            write_end_elem(writer, "is").map_err(ExportError::Internal)?;
            write_end_elem(writer, "c").map_err(ExportError::Internal)?;
        }

        write_end_elem(writer, "row").map_err(ExportError::Internal)?;
        Ok(())
    };

    let headers: Vec<String> = columns.iter().map(|(h, _)| (*h).to_string()).collect();
    write_row(&mut sheet, &mut row_number, &headers, 34, 1)?;

    for (index, bug) in rows.iter().enumerate() {
        let code = format!("BUG-{:04}", bug.id);
        let desc_parts = chunks(&bug.description, 38, 18);
        let res_parts = chunks(&bug.resolution, 32, 18);
        let title_lines = chunks(&bug.title, 28, 18)
            .into_iter()
            .map(|(_, n)| n)
            .max()
            .unwrap_or(1);
        let max_parts = desc_parts.len().max(res_parts.len()).max(1);
        let img_label = if bug.image_count > 0 {
            format!("{} 张", bug.image_count)
        } else {
            "无".to_string()
        };

        for part in 0..max_parts {
            let (desc_text, desc_lines) = desc_parts
                .get(part)
                .cloned()
                .unwrap_or_else(|| (String::new(), 1));
            let (res_text, res_lines) = res_parts
                .get(part)
                .cloned()
                .unwrap_or_else(|| (String::new(), 1));
            let cells = if part == 0 {
                vec![
                    code.clone(),
                    bug.project_name.clone(),
                    bug.module_name.clone(),
                    bug.title.clone(),
                    desc_text,
                    bug.severity.clone(),
                    bug.status.clone(),
                    bug.developers.clone(),
                    bug.testers.clone(),
                    res_text,
                    img_label.clone(),
                    bug.due_date.clone(),
                    bug.created_at.clone(),
                    bug.updated_at.clone(),
                ]
            } else {
                vec![
                    format!("{code}（续）"),
                    String::new(),
                    String::new(),
                    String::new(),
                    desc_text,
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                    res_text,
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                ]
            };
            let max_lines = desc_lines
                .max(res_lines)
                .max(if part == 0 { title_lines } else { 1 });
            let row_height = (max_lines * 21 + 14).clamp(32, 409);
            let style = if index % 2 == 0 { 2 } else { 3 };
            write_row(&mut sheet, &mut row_number, &cells, row_height, style)?;
        }
    }

    write_end_elem(&mut sheet, "sheetData").map_err(ExportError::Internal)?;

    write_empty_elem(&mut sheet, "printOptions", &[("horizontalCentered", "1")])
        .map_err(ExportError::Internal)?;
    write_empty_elem(
        &mut sheet,
        "pageMargins",
        &[
            ("left", "0.3"),
            ("right", "0.3"),
            ("top", "0.4"),
            ("bottom", "0.4"),
            ("header", "0.15"),
            ("footer", "0.15"),
        ],
    )
    .map_err(ExportError::Internal)?;
    write_empty_elem(
        &mut sheet,
        "pageSetup",
        &[
            ("paperSize", "9"),
            ("orientation", "landscape"),
            ("scale", "80"),
        ],
    )
    .map_err(ExportError::Internal)?;

    write_start_elem(&mut sheet, "headerFooter", &[]).map_err(ExportError::Internal)?;
    write_start_elem(&mut sheet, "oddFooter", &[]).map_err(ExportError::Internal)?;
    sheet
        .write_event(Event::Text(BytesText::new(
            "DevHub  缺陷列表&C&[Page] / &[Pages]",
        )))
        .map_err(|e| ExportError::Internal(e.to_string()))?;
    write_end_elem(&mut sheet, "oddFooter").map_err(ExportError::Internal)?;
    write_end_elem(&mut sheet, "headerFooter").map_err(ExportError::Internal)?;

    write_end_elem(&mut sheet, "worksheet").map_err(ExportError::Internal)?;
    let sheet_xml = sheet.into_inner();
    let styles_xml = cached_styles_xml();

    let workbook_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <workbook xmlns=\"{NS}\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\">\
         <bookViews><workbookView/></bookViews>\
         <sheets><sheet name=\"缺陷列表\" sheetId=\"1\" r:id=\"rId1\"/></sheets>\
         <definedNames>\
         <definedName name=\"_xlnm.Print_Titles\" localSheetId=\"0\">'缺陷列表'!$1:$1,'缺陷列表'!$A:$A</definedName>\
         <definedName name=\"_xlnm.Print_Area\" localSheetId=\"0\">'缺陷列表'!$A$1:${}${row_number}</definedName>\
         </definedNames></workbook>",
        column(columns.len())
    );

    let content_types = "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
        <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
        <Default Extension=\"xml\" ContentType=\"application/xml\"/>\
        <Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>\
        <Override PartName=\"/xl/worksheets/sheet1.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>\
        <Override PartName=\"/xl/styles.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml\"/>\
        </Types>";

    let root_rels = format!(
        "<Relationships xmlns=\"{PACKAGE_NS}\">\
         <Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"xl/workbook.xml\"/>\
         </Relationships>"
    );

    let workbook_rels = format!(
        "<Relationships xmlns=\"{PACKAGE_NS}\">\
         <Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet1.xml\"/>\
         <Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"styles.xml\"/>\
         </Relationships>"
    );

    let mut buffer = Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut buffer);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

        let entries: [(&str, &[u8]); 6] = [
            ("[Content_Types].xml", content_types.as_bytes()),
            ("_rels/.rels", root_rels.as_bytes()),
            ("xl/workbook.xml", workbook_xml.as_bytes()),
            ("xl/_rels/workbook.xml.rels", workbook_rels.as_bytes()),
            ("xl/styles.xml", styles_xml),
            ("xl/worksheets/sheet1.xml", &sheet_xml),
        ];

        for (name, bytes) in entries {
            zip.start_file(name, opts)
                .map_err(|e| ExportError::Internal(e.to_string()))?;
            zip.write_all(bytes)
                .map_err(|e| ExportError::Internal(e.to_string()))?;
        }
        zip.finish()
            .map_err(|e| ExportError::Internal(e.to_string()))?;
    }

    Ok(buffer.into_inner())
}
