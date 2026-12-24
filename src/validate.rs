//! Input checks shared by the API handlers. Each returns a 400 with a
//! message that names the offending field.

use crate::error::{AppError, AppResult};

fn bad(msg: String) -> AppError {
    AppError::BadRequest(msg)
}

/// Trims, then requires 1..=max characters and no control characters.
pub fn label(field: &str, value: &str, max: usize) -> AppResult<String> {
    let value = value.trim();
    let len = value.chars().count();
    if len == 0 || len > max {
        return Err(bad(format!("{field} must be 1 to {max} characters")));
    }
    no_control_chars(field, value)?;
    Ok(value.to_string())
}

/// Like [`label`] but without trimming: for secrets, where leading or
/// trailing spaces may be intentional.
pub fn secret(field: &str, value: &str, max: usize) -> AppResult<String> {
    let len = value.chars().count();
    if len == 0 || len > max {
        return Err(bad(format!(
            "{field} must be 1 to {max} characters (use null for none)"
        )));
    }
    no_control_chars(field, value)?;
    Ok(value.to_string())
}

/// Control characters (newlines included) are never legitimate in the values
/// we accept, and could smuggle extra lines into files and logs.
pub fn no_control_chars(field: &str, value: &str) -> AppResult<()> {
    if value.chars().any(char::is_control) {
        return Err(bad(format!("{field} must not contain control characters")));
    }
    Ok(())
}
