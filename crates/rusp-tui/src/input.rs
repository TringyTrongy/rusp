use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

/// A single-line text field.
#[derive(Debug, Default, Clone)]
pub struct TextField {
    pub value: String,
    cursor: usize, // in chars
}

impl TextField {
    pub fn new(value: impl Into<String>) -> Self {
        let value = value.into();
        let cursor = value.chars().count();
        Self { value, cursor }
    }

    fn len(&self) -> usize {
        self.value.chars().count()
    }

    fn byte_index(&self, chars: usize) -> usize {
        self.value
            .char_indices()
            .nth(chars)
            .map_or(self.value.len(), |(i, _)| i)
    }

    pub fn insert_str(&mut self, s: &str) {
        let s: String = s.chars().filter(|c| !c.is_control()).collect();
        let at = self.byte_index(self.cursor);
        self.value.insert_str(at, &s);
        self.cursor += s.chars().count();
    }

    /// Returns whether the key was consumed.
    pub fn handle(&mut self, key: KeyEvent) -> bool {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Char('u') if ctrl => {
                self.value.clear();
                self.cursor = 0;
            }
            KeyCode::Char(c) if !ctrl => {
                let at = self.byte_index(self.cursor);
                self.value.insert(at, c);
                self.cursor += 1;
            }
            KeyCode::Backspace if self.cursor > 0 => {
                self.cursor -= 1;
                let at = self.byte_index(self.cursor);
                self.value.remove(at);
            }
            KeyCode::Delete if self.cursor < self.len() => {
                let at = self.byte_index(self.cursor);
                self.value.remove(at);
            }
            KeyCode::Left => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Right => self.cursor = (self.cursor + 1).min(self.len()),
            KeyCode::Home => self.cursor = 0,
            KeyCode::End => self.cursor = self.len(),
            _ => return false,
        }
        true
    }

    /// The text to show in `width` columns and where the cursor sits in it.
    pub fn view(&self, width: usize, mask: bool) -> (String, usize) {
        let width = width.max(1);
        let skip = (self.cursor + 1).saturating_sub(width);
        let shown: String = if mask {
            "•"
                .repeat(self.len())
                .chars()
                .skip(skip)
                .take(width)
                .collect()
        } else {
            self.value.chars().skip(skip).take(width).collect()
        };
        (shown, self.cursor - skip)
    }
}
