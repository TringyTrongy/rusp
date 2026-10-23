//! The app's icon set: 20×20, 1.75 stroke, round joins, drawn in currentColor.

use leptos::prelude::*;

#[derive(Clone, Copy)]
pub enum Icon {
    Plus,
    FolderPlus,
    Folder,
    Close,
    Check,
    Copy,
    Alert,
    Scan,
    Phone,
    Computer,
    Terminal,
    More,
    Arrow,
}

impl Icon {
    fn paths(self) -> &'static [&'static str] {
        match self {
            Icon::Plus => &["M10 4.5v11M4.5 10h11"],
            Icon::FolderPlus => &[
                "M2.75 5.5c0-.69.56-1.25 1.25-1.25h3.3l1.7 1.9h7c.69 0 1.25.56 1.25 1.25v7.6c0 .69-.56 1.25-1.25 1.25H4c-.69 0-1.25-.56-1.25-1.25z",
                "M10 9v4.6M7.7 11.3h4.6",
            ],
            Icon::Folder => &[
                "M2.75 5.5c0-.69.56-1.25 1.25-1.25h3.3l1.7 1.9h7c.69 0 1.25.56 1.25 1.25v7.6c0 .69-.56 1.25-1.25 1.25H4c-.69 0-1.25-.56-1.25-1.25z",
            ],
            Icon::Close => &["M5.5 5.5l9 9M14.5 5.5l-9 9"],
            Icon::Check => &["M4.75 10.5l3.4 3.4 7.1-7.8"],
            Icon::Copy => &[
                "M8.25 7.25h7c.69 0 1.25.56 1.25 1.25v7c0 .69-.56 1.25-1.25 1.25h-7C7.56 16.75 7 16.19 7 15.5v-7c0-.69.56-1.25 1.25-1.25z",
                "M13 7.25V4.5c0-.69-.56-1.25-1.25-1.25h-7c-.69 0-1.25.56-1.25 1.25v7c0 .69.56 1.25 1.25 1.25H7",
            ],
            Icon::Alert => &["M10 3.4l7.1 12.6H2.9z", "M10 8.3v3.6", "M10 14.1v.01"],
            Icon::Scan => &[
                "M3.25 7V4.5c0-.69.56-1.25 1.25-1.25H7",
                "M13 3.25h2.5c.69 0 1.25.56 1.25 1.25V7",
                "M16.75 13v2.5c0 .69-.56 1.25-1.25 1.25H13",
                "M7 16.75H4.5c-.69 0-1.25-.56-1.25-1.25V13",
                "M6.25 10h7.5",
            ],
            Icon::Phone => &[
                "M6.75 2.75h6.5c.69 0 1.25.56 1.25 1.25v12c0 .69-.56 1.25-1.25 1.25h-6.5c-.69 0-1.25-.56-1.25-1.25V4c0-.69.56-1.25 1.25-1.25z",
                "M9 14.5h2",
            ],
            Icon::Computer => &[
                "M3.75 4h12.5c.69 0 1.25.56 1.25 1.25v7.5c0 .69-.56 1.25-1.25 1.25H3.75c-.69 0-1.25-.56-1.25-1.25v-7.5C2.5 4.56 3.06 4 3.75 4z",
                "M10 14v2.75",
                "M7.25 16.75h5.5",
            ],
            Icon::Terminal => &[
                "M3.75 4h12.5c.69 0 1.25.56 1.25 1.25v9.5c0 .69-.56 1.25-1.25 1.25H3.75c-.69 0-1.25-.56-1.25-1.25v-9.5C2.5 4.56 3.06 4 3.75 4z",
                "M6 8l2.25 2L6 12",
                "M10.25 12h3.5",
            ],
            Icon::More => &[
                "M4.75 9.25a.75.75 0 1 0 0 1.5a.75.75 0 1 0 0-1.5z",
                "M10 9.25a.75.75 0 1 0 0 1.5a.75.75 0 1 0 0-1.5z",
                "M15.25 9.25a.75.75 0 1 0 0 1.5a.75.75 0 1 0 0-1.5z",
            ],
            Icon::Arrow => &["M4 10h11.5", "M11 5.5l4.5 4.5-4.5 4.5"],
        }
    }
}

#[component]
pub fn Ico(icon: Icon) -> impl IntoView {
    view! {
        <svg
            class="icon"
            viewBox="0 0 20 20"
            fill="none"
            stroke="currentColor"
            stroke-width="1.75"
            stroke-linecap="round"
            stroke-linejoin="round"
            aria-hidden="true"
        >
            {icon.paths().iter().map(|d| view! { <path d=*d /> }).collect_view()}
        </svg>
    }
}
