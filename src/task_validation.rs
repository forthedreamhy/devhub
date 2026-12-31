//! Development task title and description character-whitelist validation
//! (port of `task_validation.py`).

use serde_json::Value;

fn is_chinese(ch: char) -> bool {
    matches!(
        ch,
        '\u{3007}' | '\u{3400}'..='\u{4dbf}' | '\u{4e00}'..='\u{9fff}' | '\u{f900}'..='\u{faff}'
    )
}

fn is_allowed_title_char(ch: char) -> bool {
    is_chinese(ch) || ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-')
}

fn is_allowed_description_char(ch: char) -> bool {
    is_chinese(ch)
        || ch.is_ascii_alphanumeric()
        || matches!(
            ch,
            '-' | '_'
                | '.'
                | ','
                | '@'
                | '*'
                | '+'
                | '#'
                | '&'
                | '，'
                | '。'
                | '、'
                | '\\'
                | '/'
                | '['
                | ']'
                | '【'
                | '】'
        )
}

/// Validate raw JSON title/description values with exact `task_validation.py` semantics.
pub fn validate_values(
    title: Option<&Value>,
    description: Option<&Value>,
) -> Result<(String, String), &'static str> {
    let title_str = match title.and_then(Value::as_str) {
        Some(s) if !s.is_empty() => s,
        _ => return Err("请填写任务名称"),
    };
    let desc_str = match description {
        None => "",
        Some(Value::String(s)) => s.as_str(),
        Some(_) => return Err("任务说明必须为文本"),
    };
    validate(title_str, desc_str)
}

/// Validate string title and description against length and character allow-lists.
pub fn validate(title: &str, description: &str) -> Result<(String, String), &'static str> {
    if title.is_empty() {
        return Err("请填写任务名称");
    }
    if title.chars().count() > 50 {
        return Err("任务名称不能超过50个字符");
    }
    if !title.chars().all(is_allowed_title_char) {
        return Err("任务名称只允许中文、英文字母、数字、-和_，不能包含空格或换行");
    }
    if description.chars().count() > 500 {
        return Err("任务说明不能超过500个字符");
    }
    if !description.chars().all(is_allowed_description_char) {
        return Err(
            "任务说明只允许中文、英文字母、数字及-_.,@*+#&，。、\\/[]【】，不能包含空格或换行",
        );
    }
    Ok((title.to_string(), description.to_string()))
}
