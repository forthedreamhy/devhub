//! Pure-Rust OOXML `.xlsx` exporter for weekly reports (port of `weekly_export.py`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Cursor, Write};
use std::sync::OnceLock;

use quick_xml::events::{BytesDecl, BytesEnd, BytesStart, BytesText, Event};
use quick_xml::Writer;
use regex::Regex;
use rusqlite::{params_from_iter, Connection};
use serde_json::Value;
use unicode_width::UnicodeWidthChar;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::weekly::{WeeklyEntry, WeeklyReportDetail};

pub const NS: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
const PACKAGE_NS: &str = "http://schemas.openxmlformats.org/package/2006/relationships";

#[derive(Debug)]
pub enum ExportError {
    BadRequest(String),
    NotFound(String),
    Internal(String),
}

pub fn column(mut index: usize) -> String {
    let mut name = String::new();
    while index > 0 {
        let digit = (index - 1) % 26;
        index = (index - 1) / 26;
        name.insert(0, (b'A' + digit as u8) as char);
    }
    name
}

/// Remove XML 1.0 illegal control characters and normalize line endings to `\n`.
pub fn clean_text(value: &str) -> String {
    let normalized = value.replace("\r\n", "\n").replace('\r', "\n");
    normalized
        .chars()
        .filter(|&c| {
            let code = c as u32;
            c == '\t'
                || c == '\n'
                || (0x20..=0xD7FF).contains(&code)
                || (0xE000..=0xFFFD).contains(&code)
                || (0x10000..=0x10FFFF).contains(&code)
        })
        .collect()
}

fn char_display_width(ch: char) -> usize {
    if ch == '\t' {
        4
    } else if ch.width() == Some(2) {
        2
    } else {
        1
    }
}

/// Losslessly split long text into continuation chunks respecting Excel's 409pt row height limit.
pub fn chunks(value: &str, width: usize, max_lines: usize) -> Vec<(String, usize)> {
    let cleaned = clean_text(value);
    let mut result: Vec<(String, usize)> = Vec::new();
    let mut start_byte = 0usize;
    let mut lines = 1usize;
    let mut used = 0usize;

    for (idx, ch) in cleaned.char_indices() {
        let size = char_display_width(ch);
        let next_line = ch == '\n' || used + size > width;
        if next_line && lines == max_lines {
            let end_byte = if ch == '\n' { idx + ch.len_utf8() } else { idx };
            result.push((cleaned[start_byte..end_byte].to_string(), lines));
            start_byte = end_byte;
            lines = 1;
            used = if ch == '\n' { 0 } else { size };
        } else if next_line {
            lines += 1;
            used = if ch == '\n' { 0 } else { size };
        } else {
            used += size;
        }
    }

    if start_byte < cleaned.len() || result.is_empty() {
        result.push((cleaned[start_byte..].to_string(), lines));
    }
    result
}

fn ooxml_escape_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"_x([0-9A-Fa-f]{4})_").expect("valid ooxml regex"))
}

pub(crate) fn escape_ooxml_cell_text(value: &str) -> String {
    let cleaned = clean_text(value);
    ooxml_escape_regex()
        .replace_all(&cleaned, "_x005F_x${1}_")
        .into_owned()
}

pub fn snapshot(
    db: &Connection,
    raw_ids: Option<&Value>,
) -> Result<Vec<WeeklyReportDetail>, ExportError> {
    let Some(arr) = raw_ids.and_then(Value::as_array) else {
        return Err(ExportError::BadRequest(
            "请选择 1–100 个有效的周报任务".to_string(),
        ));
    };
    if arr.is_empty() || arr.len() > 100 {
        return Err(ExportError::BadRequest(
            "请选择 1–100 个有效的周报任务".to_string(),
        ));
    }

    let mut seen = HashSet::new();
    let mut unique_ids = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(id) = item.as_i64() else {
            return Err(ExportError::BadRequest(
                "请选择 1–100 个有效的周报任务".to_string(),
            ));
        };
        if id <= 0 {
            return Err(ExportError::BadRequest(
                "请选择 1–100 个有效的周报任务".to_string(),
            ));
        }
        if seen.insert(id) {
            unique_ids.push(id);
        }
    }

    // Batch fetch all requested weekly reports and their entries in 2 SQL queries (eliminates 2N N+1).
    let placeholders = vec!["?"; unique_ids.len()].join(",");
    let req_sql = format!(
        "SELECT id, title, week_start, week_end, due_at, note, created_by, created_at \
         FROM weekly_requests WHERE id IN ({placeholders})"
    );
    let mut reports_map: HashMap<i64, WeeklyReportDetail> =
        HashMap::with_capacity(unique_ids.len());
    {
        let mut stmt = db
            .prepare(&req_sql)
            .map_err(|e| ExportError::Internal(e.to_string()))?;
        let mut rows = stmt
            .query(params_from_iter(unique_ids.iter()))
            .map_err(|e| ExportError::Internal(e.to_string()))?;
        while let Some(r) = rows
            .next()
            .map_err(|e| ExportError::Internal(e.to_string()))?
        {
            let id: i64 = r.get(0).map_err(|e| ExportError::Internal(e.to_string()))?;
            reports_map.insert(
                id,
                WeeklyReportDetail {
                    id,
                    title: r.get(1).map_err(|e| ExportError::Internal(e.to_string()))?,
                    week_start: r.get(2).map_err(|e| ExportError::Internal(e.to_string()))?,
                    week_end: r.get(3).map_err(|e| ExportError::Internal(e.to_string()))?,
                    due_at: r.get(4).map_err(|e| ExportError::Internal(e.to_string()))?,
                    note: r.get(5).map_err(|e| ExportError::Internal(e.to_string()))?,
                    created_by: r.get(6).map_err(|e| ExportError::Internal(e.to_string()))?,
                    created_at: r.get(7).map_err(|e| ExportError::Internal(e.to_string()))?,
                    entries: Vec::new(),
                },
            );
        }
    }

    let entries_sql = format!(
        "SELECT e.request_id, e.user_id, e.completed_work, e.next_plan, e.issues, \
                e.read_at, e.submitted_at, e.updated_at, e.content, u.name, u.username \
         FROM weekly_entries e JOIN users u ON u.id=e.user_id \
         WHERE e.request_id IN ({placeholders}) AND u.deleted_at IS NULL \
         ORDER BY e.request_id, u.id"
    );
    {
        let mut stmt = db
            .prepare(&entries_sql)
            .map_err(|e| ExportError::Internal(e.to_string()))?;
        let mut rows = stmt
            .query(params_from_iter(unique_ids.iter()))
            .map_err(|e| ExportError::Internal(e.to_string()))?;
        while let Some(r) = rows
            .next()
            .map_err(|e| ExportError::Internal(e.to_string()))?
        {
            let req_id: i64 = r.get(0).map_err(|e| ExportError::Internal(e.to_string()))?;
            if let Some(report) = reports_map.get_mut(&req_id) {
                report.entries.push(WeeklyEntry {
                    request_id: req_id,
                    user_id: r.get(1).map_err(|e| ExportError::Internal(e.to_string()))?,
                    completed_work: r.get(2).map_err(|e| ExportError::Internal(e.to_string()))?,
                    next_plan: r.get(3).map_err(|e| ExportError::Internal(e.to_string()))?,
                    issues: r.get(4).map_err(|e| ExportError::Internal(e.to_string()))?,
                    read_at: r.get(5).map_err(|e| ExportError::Internal(e.to_string()))?,
                    submitted_at: r.get(6).map_err(|e| ExportError::Internal(e.to_string()))?,
                    updated_at: r.get(7).map_err(|e| ExportError::Internal(e.to_string()))?,
                    content: r.get(8).map_err(|e| ExportError::Internal(e.to_string()))?,
                    name: r.get(9).map_err(|e| ExportError::Internal(e.to_string()))?,
                    username: r
                        .get(10)
                        .map_err(|e| ExportError::Internal(e.to_string()))?,
                });
            }
        }
    }

    let mut reports = Vec::with_capacity(unique_ids.len());
    for request_id in unique_ids {
        let Some(report) = reports_map.remove(&request_id) else {
            return Err(ExportError::NotFound(
                "所选周报任务不存在，请刷新后重试".to_string(),
            ));
        };
        if report.entries.is_empty()
            || report
                .entries
                .iter()
                .any(|e| e.submitted_at.is_none() || e.content.trim().is_empty())
        {
            return Err(ExportError::BadRequest(format!(
                "周报“{}”尚未全部填写完成，无法导出",
                report.title
            )));
        }
        reports.push(report);
    }

    reports.sort_by(|a, b| {
        (&a.week_start, &a.week_end, a.id).cmp(&(&b.week_start, &b.week_end, b.id))
    });
    Ok(reports)
}

pub(crate) fn write_empty_elem(
    writer: &mut Writer<Vec<u8>>,
    name: &str,
    attrs: &[(&str, &str)],
) -> Result<(), String> {
    let mut elem = BytesStart::new(name);
    for (k, v) in attrs {
        elem.push_attribute((*k, *v));
    }
    writer
        .write_event(Event::Empty(elem))
        .map_err(|e| e.to_string())
}

pub(crate) fn write_start_elem(
    writer: &mut Writer<Vec<u8>>,
    name: &str,
    attrs: &[(&str, &str)],
) -> Result<(), String> {
    let mut elem = BytesStart::new(name);
    for (k, v) in attrs {
        elem.push_attribute((*k, *v));
    }
    writer
        .write_event(Event::Start(elem))
        .map_err(|e| e.to_string())
}

pub(crate) fn write_end_elem(writer: &mut Writer<Vec<u8>>, name: &str) -> Result<(), String> {
    writer
        .write_event(Event::End(BytesEnd::new(name)))
        .map_err(|e| e.to_string())
}

pub(crate) fn cached_styles_xml() -> &'static [u8] {
    static STYLES_XML: OnceLock<Vec<u8>> = OnceLock::new();
    STYLES_XML
        .get_or_init(|| build_styles_xml().expect("build static OOXML styles.xml"))
        .as_slice()
}

fn build_styles_xml() -> Result<Vec<u8>, String> {
    let mut w = Writer::new(Vec::new());
    w.write_event(Event::Decl(BytesDecl::new("1.0", Some("utf-8"), None)))
        .map_err(|e| e.to_string())?;
    write_start_elem(&mut w, "styleSheet", &[("xmlns", NS)])?;

    write_start_elem(&mut w, "fonts", &[("count", "2")])?;
    for (bold, color) in [(false, "FF263C32"), (true, "FFFFFFFF")] {
        write_start_elem(&mut w, "font", &[])?;
        write_empty_elem(&mut w, "sz", &[("val", "12")])?;
        write_empty_elem(&mut w, "color", &[("rgb", color)])?;
        write_empty_elem(&mut w, "name", &[("val", "Microsoft YaHei")])?;
        if bold {
            write_empty_elem(&mut w, "b", &[])?;
        }
        write_end_elem(&mut w, "font")?;
    }
    write_end_elem(&mut w, "fonts")?;

    write_start_elem(&mut w, "fills", &[("count", "5")])?;
    for (pattern, color) in [
        ("none", None),
        ("gray125", None),
        ("solid", Some("FF425D4C")),
        ("solid", Some("FFF1F5EF")),
        ("solid", Some("FFE5EDE2")),
    ] {
        write_start_elem(&mut w, "fill", &[])?;
        if let Some(rgb) = color {
            write_start_elem(&mut w, "patternFill", &[("patternType", pattern)])?;
            write_empty_elem(&mut w, "fgColor", &[("rgb", rgb)])?;
            write_empty_elem(&mut w, "bgColor", &[("indexed", "64")])?;
            write_end_elem(&mut w, "patternFill")?;
        } else {
            write_empty_elem(&mut w, "patternFill", &[("patternType", pattern)])?;
        }
        write_end_elem(&mut w, "fill")?;
    }
    write_end_elem(&mut w, "fills")?;

    write_start_elem(&mut w, "borders", &[("count", "3")])?;
    for color in [None, Some("FFD6DFD5"), Some("FFFFFFFF")] {
        write_start_elem(&mut w, "border", &[])?;
        for edge in ["left", "right", "top", "bottom"] {
            if let Some(rgb) = color {
                write_start_elem(&mut w, edge, &[("style", "thin")])?;
                write_empty_elem(&mut w, "color", &[("rgb", rgb)])?;
                write_end_elem(&mut w, edge)?;
            } else {
                write_empty_elem(&mut w, edge, &[])?;
            }
        }
        write_empty_elem(&mut w, "diagonal", &[])?;
        write_end_elem(&mut w, "border")?;
    }
    write_end_elem(&mut w, "borders")?;

    write_start_elem(&mut w, "cellStyleXfs", &[("count", "1")])?;
    write_empty_elem(
        &mut w,
        "xf",
        &[
            ("numFmtId", "0"),
            ("fontId", "0"),
            ("fillId", "0"),
            ("borderId", "0"),
        ],
    )?;
    write_end_elem(&mut w, "cellStyleXfs")?;

    write_start_elem(&mut w, "cellXfs", &[("count", "5")])?;
    for (font, fill, border, horizontal, vertical) in [
        ("0", "0", "0", "left", "top"),
        ("1", "2", "2", "center", "center"),
        ("0", "0", "1", "left", "top"),
        ("0", "3", "1", "left", "top"),
        ("0", "4", "1", "center", "center"),
    ] {
        write_start_elem(
            &mut w,
            "xf",
            &[
                ("numFmtId", "0"),
                ("fontId", font),
                ("fillId", fill),
                ("borderId", border),
                ("xfId", "0"),
                ("applyAlignment", "1"),
                ("applyFont", "1"),
                ("applyFill", "1"),
                ("applyBorder", "1"),
            ],
        )?;
        write_empty_elem(
            &mut w,
            "alignment",
            &[
                ("horizontal", horizontal),
                ("vertical", vertical),
                ("wrapText", "1"),
                ("indent", "1"),
            ],
        )?;
        write_end_elem(&mut w, "xf")?;
    }
    write_end_elem(&mut w, "cellXfs")?;

    write_start_elem(&mut w, "cellStyles", &[("count", "1")])?;
    write_empty_elem(
        &mut w,
        "cellStyle",
        &[("name", "Normal"), ("xfId", "0"), ("builtinId", "0")],
    )?;
    write_end_elem(&mut w, "cellStyles")?;

    write_end_elem(&mut w, "styleSheet")?;
    Ok(w.into_inner())
}

pub fn build(reports: &[WeeklyReportDetail]) -> Result<Vec<u8>, ExportError> {
    let mut people: BTreeMap<i64, &WeeklyEntry> = BTreeMap::new();
    for report in reports {
        for entry in &report.entries {
            people.insert(entry.user_id, entry);
        }
    }
    let ids: Vec<i64> = people.keys().copied().collect();
    if ids.len() > 16383 {
        return Err(ExportError::BadRequest(
            "人员数量超过 Excel 列数限制".to_string(),
        ));
    }

    let mut name_counts: HashMap<&str, usize> = HashMap::new();
    for entry in people.values() {
        *name_counts.entry(entry.name.as_str()).or_insert(0) += 1;
    }

    let mut headers: Vec<String> = Vec::with_capacity(ids.len() + 1);
    headers.push("日期".to_string());
    for uid in &ids {
        let entry = people[uid];
        if name_counts[entry.name.as_str()] > 1 {
            headers.push(format!("{}（{}）", entry.name, entry.username));
        } else {
            headers.push(entry.name.clone());
        }
    }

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
            ("showGridLines", "0"),
            ("zoomScale", "85"),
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

    let max_col_str = headers.len().to_string();
    write_start_elem(&mut sheet, "cols", &[]).map_err(ExportError::Internal)?;
    write_empty_elem(
        &mut sheet,
        "col",
        &[
            ("min", "1"),
            ("max", "1"),
            ("width", "26"),
            ("customWidth", "1"),
        ],
    )
    .map_err(ExportError::Internal)?;
    write_empty_elem(
        &mut sheet,
        "col",
        &[
            ("min", "2"),
            ("max", max_col_str.as_str()),
            ("width", "46"),
            ("customWidth", "1"),
        ],
    )
    .map_err(ExportError::Internal)?;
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

    let header_lines = headers
        .iter()
        .flat_map(|h| chunks(h, 40, 1000))
        .map(|(_, n)| n)
        .max()
        .unwrap_or(1);
    let header_height = (header_lines * 21 + 14).clamp(42, 409);
    write_row(&mut sheet, &mut row_number, &headers, header_height, 1)?;

    for (index, report) in reports.iter().enumerate() {
        let mut entry_chunks: HashMap<i64, Vec<(String, usize)>> = HashMap::new();
        for e in &report.entries {
            entry_chunks.insert(e.user_id, chunks(&e.content, 40, 18));
        }
        let max_parts = entry_chunks.values().map(Vec::len).max().unwrap_or(1);
        let default_missing = vec![("未下发".to_string(), 1usize)];

        for part in 0..max_parts {
            let label = format!("{}\n至 {}", report.week_start, report.week_end);
            let mut cells = Vec::with_capacity(ids.len() + 1);
            let mut max_lines = chunks(&label, 22, 10000)
                .into_iter()
                .map(|(_, n)| n)
                .max()
                .unwrap_or(1);
            cells.push(label);

            for uid in &ids {
                let parts = entry_chunks.get(uid).unwrap_or(&default_missing);
                if let Some((text, line_count)) = parts.get(part) {
                    cells.push(text.clone());
                    max_lines = max_lines.max(*line_count);
                } else {
                    cells.push(String::new());
                }
            }

            let row_height = (max_lines * 21 + 18).clamp(100, 409);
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
            ("scale", "85"),
        ],
    )
    .map_err(ExportError::Internal)?;

    write_start_elem(&mut sheet, "headerFooter", &[]).map_err(ExportError::Internal)?;
    write_start_elem(&mut sheet, "oddFooter", &[]).map_err(ExportError::Internal)?;
    sheet
        .write_event(Event::Text(BytesText::new(
            "DevHub  周报汇总&C&[Page] / &[Pages]",
        )))
        .map_err(|e| ExportError::Internal(e.to_string()))?;
    write_end_elem(&mut sheet, "oddFooter").map_err(ExportError::Internal)?;
    write_end_elem(&mut sheet, "headerFooter").map_err(ExportError::Internal)?;

    if ids.len() > 3 {
        let breaks: Vec<usize> = (4..headers.len()).step_by(3).collect();
        let count_str = breaks.len().to_string();
        write_start_elem(
            &mut sheet,
            "colBreaks",
            &[
                ("count", count_str.as_str()),
                ("manualBreakCount", count_str.as_str()),
            ],
        )
        .map_err(ExportError::Internal)?;
        for col in breaks {
            let id_str = col.to_string();
            write_empty_elem(
                &mut sheet,
                "brk",
                &[
                    ("id", id_str.as_str()),
                    ("min", "0"),
                    ("max", "1048575"),
                    ("man", "1"),
                ],
            )
            .map_err(ExportError::Internal)?;
        }
        write_end_elem(&mut sheet, "colBreaks").map_err(ExportError::Internal)?;
    }

    write_end_elem(&mut sheet, "worksheet").map_err(ExportError::Internal)?;
    let sheet_xml = sheet.into_inner();
    let styles_xml = cached_styles_xml();

    let workbook_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <workbook xmlns=\"{NS}\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\">\
         <bookViews><workbookView/></bookViews>\
         <sheets><sheet name=\"周报汇总\" sheetId=\"1\" r:id=\"rId1\"/></sheets>\
         <definedNames>\
         <definedName name=\"_xlnm.Print_Titles\" localSheetId=\"0\">'周报汇总'!$1:$1,'周报汇总'!$A:$A</definedName>\
         <definedName name=\"_xlnm.Print_Area\" localSheetId=\"0\">'周报汇总'!$A$1:${}${row_number}</definedName>\
         </definedNames></workbook>",
        column(headers.len())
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
