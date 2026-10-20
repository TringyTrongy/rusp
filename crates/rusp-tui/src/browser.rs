//! A small file browser for picking what to send.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use ratatui::widgets::ListState;

use crate::input::TextField;

pub struct Entry {
    pub name: String,
    pub path: PathBuf,
    pub is_dir: bool,
    pub size: u64,
}

pub struct Browser {
    /// `None` lists the drives (Windows only).
    pub dir: Option<PathBuf>,
    pub entries: Vec<Entry>,
    pub state: ListState,
    pub marked: BTreeSet<PathBuf>,
    pub show_hidden: bool,
    pub error: Option<String>,
    /// Active "go to path" prompt.
    pub goto: Option<TextField>,
}

impl Browser {
    pub fn new(start: PathBuf) -> Self {
        let mut b = Browser {
            dir: Some(start),
            entries: Vec::new(),
            state: ListState::default(),
            marked: BTreeSet::new(),
            show_hidden: false,
            error: None,
            goto: None,
        };
        b.load();
        b
    }

    pub fn load(&mut self) {
        self.entries.clear();
        self.error = None;
        match &self.dir {
            None => {
                for letter in 'A'..='Z' {
                    let path = PathBuf::from(format!("{letter}:\\"));
                    if path.exists() {
                        self.entries.push(Entry {
                            name: format!("{letter}:"),
                            path,
                            is_dir: true,
                            size: 0,
                        });
                    }
                }
            }
            Some(dir) => match std::fs::read_dir(dir) {
                Ok(rd) => {
                    for e in rd.flatten() {
                        let name = e.file_name().to_string_lossy().into_owned();
                        if !self.show_hidden && name.starts_with('.') {
                            continue;
                        }
                        let path = e.path();
                        let (is_dir, size) = std::fs::metadata(&path)
                            .map(|m| (m.is_dir(), m.len()))
                            .unwrap_or((false, 0));
                        self.entries.push(Entry {
                            name,
                            path,
                            is_dir,
                            size,
                        });
                    }
                }
                Err(e) => self.error = Some(e.to_string()),
            },
        }
        self.entries.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        self.state.select(if self.entries.is_empty() {
            None
        } else {
            Some(0)
        });
    }

    fn select_path(&mut self, path: &Path) {
        if let Some(i) = self.entries.iter().position(|e| e.path == path) {
            self.state.select(Some(i));
        }
    }

    pub fn selected(&self) -> Option<&Entry> {
        self.state.selected().and_then(|i| self.entries.get(i))
    }

    pub fn move_by(&mut self, delta: isize) {
        if self.entries.is_empty() {
            return;
        }
        let cur = self.state.selected().unwrap_or(0) as isize;
        let next = (cur + delta).clamp(0, self.entries.len() as isize - 1);
        self.state.select(Some(next as usize));
    }

    pub fn open(&mut self) {
        if let Some(e) = self.selected().filter(|e| e.is_dir) {
            self.dir = Some(e.path.clone());
            self.load();
        }
    }

    pub fn go(&mut self, path: PathBuf) {
        if path.is_dir() {
            self.dir = Some(path);
            self.load();
        } else {
            self.error = Some(format!("not a folder: {}", path.display()));
        }
    }

    pub fn up(&mut self) {
        let Some(cur) = self.dir.clone() else { return };
        match cur.parent() {
            Some(parent) => {
                self.dir = Some(parent.to_path_buf());
                self.load();
                self.select_path(&cur);
            }
            None if cfg!(windows) => {
                self.dir = None;
                self.load();
                self.select_path(&cur);
            }
            None => {}
        }
    }

    pub fn toggle(&mut self) {
        if let Some(e) = self.selected() {
            if self.dir.is_none() {
                return; // whole drives are not sendable
            }
            let p = e.path.clone();
            if !self.marked.remove(&p) {
                self.marked.insert(p);
            }
            self.move_by(1);
        }
    }

    pub fn toggle_all(&mut self) {
        if self.dir.is_none() {
            return;
        }
        let all = self.entries.iter().all(|e| self.marked.contains(&e.path));
        for e in &self.entries {
            if all {
                self.marked.remove(&e.path);
            } else {
                self.marked.insert(e.path.clone());
            }
        }
    }

    pub fn toggle_hidden(&mut self) {
        self.show_hidden = !self.show_hidden;
        let keep = self.selected().map(|e| e.path.clone());
        self.load();
        if let Some(p) = keep {
            self.select_path(&p);
        }
    }

    /// What `s` would send: the marked items, or the highlighted one.
    pub fn to_send(&self) -> Vec<PathBuf> {
        if !self.marked.is_empty() {
            return self.marked.iter().cloned().collect();
        }
        match (&self.dir, self.selected()) {
            (Some(_), Some(e)) => vec![e.path.clone()],
            _ => Vec::new(),
        }
    }
}
