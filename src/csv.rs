//! Minimal RFC 4180 CSV helpers shared by report and credential import/export.

use anyhow::{Result, bail};

/// Escapes one CSV field, quoting it when it contains a comma, quote, or newline.
///
/// # Parameters
///
/// - `field`: Raw field value.
///
/// # Returns
///
/// The field text, quoted and escaped when necessary.
///
/// # Examples
///
/// ```
/// use brute::csv::escape_field;
///
/// assert_eq!(escape_field("plain"), "plain");
/// assert_eq!(escape_field("a,b"), "\"a,b\"");
/// assert_eq!(escape_field("a\"b"), "\"a\"\"b\"");
/// ```
pub fn escape_field(field: &str) -> String {
    let needs_quoting = field
        .chars()
        .any(|ch| matches!(ch, ',' | '"' | '\n' | '\r'));
    if needs_quoting {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

/// Renders one CSV row from field values.
///
/// # Parameters
///
/// - `fields`: Field values in column order.
///
/// # Returns
///
/// A comma-joined, escaped row without a trailing newline.
///
/// # Examples
///
/// ```
/// use brute::csv::row;
///
/// assert_eq!(row(&["ssh", "192.168.5.5", "22"]), "ssh,192.168.5.5,22");
/// ```
pub fn row(fields: &[&str]) -> String {
    fields
        .iter()
        .map(|field| escape_field(field))
        .collect::<Vec<_>>()
        .join(",")
}

/// Parses one CSV line into fields, honoring quoted fields and escaped quotes.
///
/// # Parameters
///
/// - `line`: A single CSV line (no trailing newline).
///
/// # Returns
///
/// Field values in column order.
///
/// # Errors
///
/// Returns an error when a quoted field is not terminated.
///
/// # Examples
///
/// ```
/// use brute::csv::parse_line;
///
/// assert_eq!(parse_line("ssh,192.168.5.5,22").unwrap(), ["ssh", "192.168.5.5", "22"]);
/// assert_eq!(parse_line("\"a,b\",\"a\"\"b\"").unwrap(), ["a,b", "a\"b"]);
/// ```
pub fn parse_line(line: &str) -> Result<Vec<String>> {
    let mut fields = Vec::new();
    let mut field = String::new();
    let mut chars = line.chars().peekable();
    let mut in_quotes = false;

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(ch);
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == ',' {
            fields.push(std::mem::take(&mut field));
        } else {
            field.push(ch);
        }
    }

    if in_quotes {
        bail!("unterminated quote in CSV line: {line}");
    }
    fields.push(field);
    Ok(fields)
}

/// Parses an entire RFC 4180 CSV document into records, supporting multi-line quoted fields.
///
/// # Parameters
///
/// - `input`: Full CSV text (LF or CRLF line endings).
///
/// # Returns
///
/// A vector of non-empty CSV rows, where each row is a vector of decoded field values.
///
/// # Errors
///
/// Returns an error when a quoted field is not terminated before end of input.
///
/// # Examples
///
/// ```
/// use brute::csv::parse_records;
///
/// let rows = parse_records("a,\"b\nc\"\n1,2\n").unwrap();
/// assert_eq!(rows, vec![vec!["a", "b\nc"], vec!["1", "2"]]);
/// ```
pub fn parse_records(input: &str) -> Result<Vec<Vec<String>>> {
    let mut records = Vec::new();
    let mut fields = Vec::new();
    let mut field = String::new();
    let mut chars = input.chars().peekable();
    let mut in_quotes = false;
    let mut field_started = false;

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(ch);
            }
        } else {
            match ch {
                '"' => {
                    in_quotes = true;
                    field_started = true;
                }
                ',' => {
                    fields.push(std::mem::take(&mut field));
                    field_started = true;
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    if field_started || !field.is_empty() || !fields.is_empty() {
                        fields.push(std::mem::take(&mut field));
                        records.push(std::mem::take(&mut fields));
                        field_started = false;
                    }
                }
                '\n' => {
                    if field_started || !field.is_empty() || !fields.is_empty() {
                        fields.push(std::mem::take(&mut field));
                        records.push(std::mem::take(&mut fields));
                        field_started = false;
                    }
                }
                other => {
                    field.push(other);
                    field_started = true;
                }
            }
        }
    }

    if in_quotes {
        bail!("unterminated quote in CSV input");
    }
    if field_started || !field.is_empty() || !fields.is_empty() {
        fields.push(field);
        records.push(fields);
    }

    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_records_supports_multiline_quoted_fields() {
        let csv = format!(
            "protocol,host,port,username,password\n{}\n",
            row(&["ssh", "10.0.0.1", "22", "root", "line1\nline2,\"quoted\""])
        );
        let records = parse_records(&csv).expect("parse multiline csv");
        assert_eq!(records.len(), 2);
        assert_eq!(records[1][4], "line1\nline2,\"quoted\"");
    }
}
