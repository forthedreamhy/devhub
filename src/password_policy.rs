//! Password length and character-class policy validation (port of `password_policy.py`).

/// Validate password length (8..=64 Unicode chars), no whitespace, and presence of
/// letter + digit + special character.
pub fn validate(password: &str) -> Result<(), &'static str> {
    let char_len = password.chars().count();
    if !(8..=64).contains(&char_len) {
        return Err("密码长度需为8–64位");
    }
    if password.chars().any(char::is_whitespace) {
        return Err("密码不能包含空格或其他空白字符");
    }
    let has_alpha = password.chars().any(char::is_alphabetic);
    let has_digit = password.chars().any(char::is_numeric);
    let has_special = password
        .chars()
        .any(|c| !c.is_alphanumeric() && !c.is_whitespace());
    if !has_alpha || !has_digit || !has_special {
        return Err("密码必须包含字母、数字和特殊字符");
    }
    Ok(())
}
