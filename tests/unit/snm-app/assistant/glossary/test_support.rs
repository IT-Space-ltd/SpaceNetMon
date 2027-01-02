/// Test-only inverse of the generated markdown subset: removes `glossary:`
/// link wrappers and backslash escapes so tests can prove the visible text of
/// a styled field is byte-identical to its plain counterpart. This is exact
/// only for text produced by [`decorate_static_text`]/
/// [`render_template_with_glossary`], which never emit other markup.
pub(crate) fn strip_glossary_markup(markdown: &str) -> String {
    let mut output = String::new();
    let mut chars = markdown.chars().peekable();
    while let Some(character) = chars.next() {
        if character == '\\' {
            if let Some(next) = chars.next() {
                output.push(next);
            }
            continue;
        }
        if character == '[' {
            let mut label = String::new();
            let mut closed = false;
            while let Some(inner) = chars.next() {
                if inner == '\\' {
                    if let Some(escaped) = chars.next() {
                        label.push(escaped);
                    }
                    continue;
                }
                if inner == ']' {
                    closed = true;
                    break;
                }
                label.push(inner);
            }
            if closed && chars.peek() == Some(&'(') {
                chars.next();
                for inner in chars.by_ref() {
                    if inner == ')' {
                        break;
                    }
                }
                output.push_str(&label);
            } else {
                output.push('[');
                output.push_str(&label);
                if closed {
                    output.push(']');
                }
            }
            continue;
        }
        output.push(character);
    }
    output
}
