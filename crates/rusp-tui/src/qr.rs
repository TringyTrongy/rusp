//! The code as a QR code in a terminal, for the Rusp app's scanner. Each
//! character cell holds two modules, one above the other, with half blocks.

use qrcode::{Color, EcLevel, QrCode};

/// Modules of light margin around the code. Scanners need a quiet zone, and a
/// terminal's own background (often dark) can't be relied on for it.
const QUIET: usize = 2;

/// Rows of `█`, `▀`, `▄` and spaces. A character's foreground is a dark
/// module and its background a light one, so print them black on white.
///
/// Like the app, this encodes the code in capitals: QR's alphanumeric mode
/// keeps even the longest code to a 25×25 grid, and codes ignore case.
pub fn rows(code: &str) -> Vec<String> {
    let Ok(qr) = QrCode::with_error_correction_level(code.to_uppercase(), EcLevel::M) else {
        return Vec::new();
    };
    let width = qr.width();
    let colors = qr.to_colors();
    let dark = |x: usize, y: usize| {
        (QUIET..QUIET + width).contains(&x)
            && (QUIET..QUIET + width).contains(&y)
            && colors[(y - QUIET) * width + (x - QUIET)] == Color::Dark
    };
    let side = width + 2 * QUIET;
    (0..side)
        .step_by(2)
        .map(|y| {
            (0..side)
                .map(|x| match (dark(x, y), dark(x, y + 1)) {
                    (true, true) => '█',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    (false, false) => ' ',
                })
                .collect()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_decode_back_to_the_code() {
        let code = "4821-abstract-zucchini-category";
        let rows: Vec<Vec<char>> = rows(code).iter().map(|r| r.chars().collect()).collect();
        let side = rows[0].len();
        assert!(side <= 25 + 2 * QUIET);
        assert_eq!(rows.len(), side.div_ceil(2));

        // Paint each cell as the two modules it stands for, 4px per module.
        const SCALE: usize = 4;
        let px = side * SCALE;
        let mut img = rqrr::PreparedImage::prepare_from_greyscale(px, px, |x, y| {
            let (col, module_row) = (x / SCALE, y / SCALE);
            let top = module_row % 2 == 0;
            let dark = match rows[module_row / 2][col] {
                '█' => true,
                '▀' => top,
                '▄' => !top,
                _ => false,
            };
            if dark { 0 } else { 255 }
        });
        let grids = img.detect_grids();
        let (_, text) = grids[0].decode().unwrap();
        assert_eq!(text.to_lowercase(), code);
    }
}
