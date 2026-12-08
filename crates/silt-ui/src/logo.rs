//! Unified Silt brand logo:
//! - Crisp supersampled RGBA icon rasterizer (`build_silt_icon_rgba`) for window titlebar,
//!   taskbar, EXE `.ico`, and `silt-256.png`
//! - Native vector `iced::widget::Canvas` header emblem (`silt_logo`)
//! - Multi-resolution Windows `.ico` + `.png` asset exporter

use iced::widget::canvas::{self, Canvas, Frame, Geometry, Path as CanvasPath};
use iced::{Color, Element, Length, Point, Rectangle, Renderer, Size, Theme};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;

/// Supersampled 4x4 anti-aliased RGBA icon generator (deep obsidian squircle +
/// glowing cyan/emerald border + 3 layered disk-strata bars symbolizing Host / Bloat / Guest).
pub fn build_silt_icon_rgba(size: u32) -> Vec<u8> {
    fn clamp01(v: f32) -> f32 {
        v.clamp(0.0, 1.0)
    }
    fn mix(a: f32, b: f32, t: f32) -> f32 {
        a + (b - a) * clamp01(t)
    }
    fn mix_rgb(a: [f32; 3], b: [f32; 3], t: f32) -> [f32; 3] {
        [mix(a[0], b[0], t), mix(a[1], b[1], t), mix(a[2], b[2], t)]
    }
    fn sd_round_box(px: f32, py: f32, bx: f32, by: f32, r: f32) -> f32 {
        let qx = px.abs() - bx + r;
        let qy = py.abs() - by + r;
        qx.max(0.0).hypot(qy.max(0.0)) + qx.max(qy).min(0.0) - r
    }

    fn sample(nx: f32, ny: f32) -> [f32; 4] {
        // Coordinates normalized to [-1, 1]
        let x = nx * 2.0 - 1.0;
        let y = ny * 2.0 - 1.0;

        let outer_d = sd_round_box(x, y, 0.90, 0.90, 0.34);
        if outer_d > 0.02 {
            return [0.0, 0.0, 0.0, 0.0];
        }
        let alpha = clamp01((0.015 - outer_d) / 0.03);

        // Background radial/diagonal obsidian gradient
        let grad_t = clamp01((x + y + 1.6) / 3.2);
        let mut rgb = mix_rgb([0.075, 0.118, 0.195], [0.035, 0.055, 0.095], grad_t);

        // Subtle cyan-to-emerald top-left ambient glow
        let glow = clamp01(1.0 - ((x + 0.35).hypot(y + 0.45) / 1.35));
        rgb = mix_rgb(rgb, [0.10, 0.32, 0.46], glow * 0.38);

        // Crisp glowing outer rim
        if outer_d > -0.075 {
            let rim_t = clamp01((outer_d + 0.075) / 0.075);
            let rim_col = mix_rgb(
                [0.220, 0.741, 0.973],
                [0.204, 0.827, 0.600],
                clamp01((x - y + 1.2) / 2.4),
            );
            rgb = mix_rgb(rgb, rim_col, rim_t * 0.92);
        }

        // Three crisp layered disk strata bars inside the squircle:
        // Top bar (Cyan: Guest ext4 active layer)
        let d_top = sd_round_box(x, y + 0.34, 0.52, 0.115, 0.09);
        // Middle bar (Violet-to-Cyan split: VHDX bloat being trimmed away)
        let d_mid_l = sd_round_box(x + 0.15, y, 0.37, 0.115, 0.09);
        let d_mid_r = sd_round_box(x - 0.38, y, 0.14, 0.115, 0.09);
        // Bottom bar (Emerald: Reclaimed healthy host headroom)
        let d_bot = sd_round_box(x, y - 0.34, 0.52, 0.115, 0.09);

        if d_top < 0.015 {
            let m = clamp01((0.015 - d_top) / 0.03);
            let col = mix_rgb([0.220, 0.780, 0.985], [0.420, 0.880, 1.0], clamp01(0.5 - y));
            rgb = mix_rgb(rgb, col, m);
        }
        if d_mid_l < 0.015 {
            let m = clamp01((0.015 - d_mid_l) / 0.03);
            let col = mix_rgb([0.650, 0.460, 0.980], [0.800, 0.580, 1.0], clamp01(0.5 + x));
            rgb = mix_rgb(rgb, col, m);
        }
        if d_mid_r < 0.015 {
            let m = clamp01((0.015 - d_mid_r) / 0.03);
            rgb = mix_rgb(rgb, [0.984, 0.749, 0.141], m * 0.95);
        }
        if d_bot < 0.015 {
            let m = clamp01((0.015 - d_bot) / 0.03);
            let col = mix_rgb(
                [0.160, 0.780, 0.560],
                [0.290, 0.900, 0.680],
                clamp01(0.5 + x * 0.5),
            );
            rgb = mix_rgb(rgb, col, m);
        }

        [rgb[0], rgb[1], rgb[2], alpha]
    }

    let mut rgba = vec![0u8; (size * size * 4) as usize];
    let sub = 4u32;
    let inv_sub2 = 1.0 / (sub * sub) as f32;

    for y in 0..size {
        for x in 0..size {
            let mut acc = [0.0_f32; 4];
            for sy in 0..sub {
                for sx in 0..sub {
                    let nx = (x as f32 + (sx as f32 + 0.5) / sub as f32) / size as f32;
                    let ny = (y as f32 + (sy as f32 + 0.5) / sub as f32) / size as f32;
                    let s = sample(nx, ny);
                    acc[0] += s[0] * s[3];
                    acc[1] += s[1] * s[3];
                    acc[2] += s[2] * s[3];
                    acc[3] += s[3];
                }
            }
            let a = (acc[3] * inv_sub2).clamp(0.0, 1.0);
            let (r, g, b) = if acc[3] > 1e-5 {
                (
                    (acc[0] / acc[3]).clamp(0.0, 1.0),
                    (acc[1] / acc[3]).clamp(0.0, 1.0),
                    (acc[2] / acc[3]).clamp(0.0, 1.0),
                )
            } else {
                (0.0, 0.0, 0.0)
            };
            let idx = ((y * size + x) * 4) as usize;
            rgba[idx] = (r * 255.0).round() as u8;
            rgba[idx + 1] = (g * 255.0).round() as u8;
            rgba[idx + 2] = (b * 255.0).round() as u8;
            rgba[idx + 3] = (a * 255.0).round() as u8;
        }
    }
    rgba
}

/// Crisp vector Silt brand mark rendered via `iced::widget::Canvas` for the app header.
pub fn silt_logo<'a, M: 'a>(size: f32) -> Element<'a, M> {
    Canvas::new(SiltLogoProgram)
        .width(Length::Fixed(size))
        .height(Length::Fixed(size))
        .into()
}

struct SiltLogoProgram;

impl<M> canvas::Program<M> for SiltLogoProgram {
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: iced::mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let s = bounds.width.min(bounds.height);
        let pad = s * 0.06;
        let box_s = s - pad * 2.0;

        // Obsidian rounded base
        let bg = CanvasPath::rounded_rectangle(
            Point::new(pad, pad),
            Size::new(box_s, box_s),
            (s * 0.24).into(),
        );
        frame.fill(&bg, Color::from_rgb(0.055, 0.086, 0.145));
        frame.stroke(
            &bg,
            canvas::Stroke::default()
                .with_color(Color::from_rgba(0.220, 0.741, 0.973, 0.75))
                .with_width((s * 0.045).max(1.2)),
        );

        let bar_h = s * 0.125;
        let bar_r = (bar_h * 0.48).into();
        let left = s * 0.22;
        let full_w = s * 0.56;

        // Top strata (Cyan: Guest ext4)
        let top = CanvasPath::rounded_rectangle(
            Point::new(left, s * 0.25),
            Size::new(full_w, bar_h),
            bar_r,
        );
        frame.fill(&top, Color::from_rgb(0.220, 0.780, 0.985));

        // Middle strata (Violet + Amber accent: VHDX bloat trimmed)
        let mid_l = CanvasPath::rounded_rectangle(
            Point::new(left, s * 0.44),
            Size::new(full_w * 0.68, bar_h),
            bar_r,
        );
        frame.fill(&mid_l, Color::from_rgb(0.753, 0.518, 0.988));
        let mid_r = CanvasPath::rounded_rectangle(
            Point::new(left + full_w * 0.76, s * 0.44),
            Size::new(full_w * 0.24, bar_h),
            bar_r,
        );
        frame.fill(&mid_r, Color::from_rgb(0.984, 0.749, 0.141));

        // Bottom strata (Emerald: Reclaimed headroom)
        let bot = CanvasPath::rounded_rectangle(
            Point::new(left, s * 0.63),
            Size::new(full_w, bar_h),
            bar_r,
        );
        frame.fill(&bot, Color::from_rgb(0.204, 0.827, 0.600));

        vec![frame.into_geometry()]
    }
}

/// Encode RGBA pixels into an in-memory PNG byte buffer.
pub fn encode_png_bytes(rgba: &[u8], width: u32, height: u32) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder
            .write_header()
            .map_err(|e| format!("png header error: {e}"))?;
        writer
            .write_image_data(rgba)
            .map_err(|e| format!("png data error: {e}"))?;
    }
    Ok(out)
}

/// Write an RGBA framebuffer directly to a PNG file on disk.
pub fn save_png_file(path: &Path, rgba: &[u8], width: u32, height: u32) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let bytes = encode_png_bytes(rgba, width, height)?;
    let file = File::create(path).map_err(|e| e.to_string())?;
    let mut w = BufWriter::new(file);
    w.write_all(&bytes).map_err(|e| e.to_string())?;
    w.flush().map_err(|e| e.to_string())?;
    Ok(())
}

/// Generate `assets/silt-256.png` and multi-resolution `assets/silt.ico` (16/32/48/256px).
pub fn export_brand_assets(assets_dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(assets_dir).map_err(|e| e.to_string())?;

    // 1. Export high-res 256x256 PNG
    let rgba_256 = build_silt_icon_rgba(256);
    save_png_file(&assets_dir.join("silt-256.png"), &rgba_256, 256, 256)?;

    // 2. Build multi-resolution Windows ICO (PNG-in-ICO, supported natively by Win10/11 & winresource)
    let sizes: [u32; 4] = [16, 32, 48, 256];
    let mut png_blobs: Vec<(u32, Vec<u8>)> = Vec::with_capacity(sizes.len());
    for &sz in &sizes {
        let rgba = if sz == 256 {
            rgba_256.clone()
        } else {
            build_silt_icon_rgba(sz)
        };
        let blob = encode_png_bytes(&rgba, sz, sz)?;
        png_blobs.push((sz, blob));
    }

    let mut ico = Vec::new();
    // ICONDIR header (6 bytes)
    ico.extend_from_slice(&0u16.to_le_bytes()); // reserved
    ico.extend_from_slice(&1u16.to_le_bytes()); // type = ICO
    ico.extend_from_slice(&(png_blobs.len() as u16).to_le_bytes());

    let mut offset = 6u32 + (png_blobs.len() as u32) * 16u32;
    for (sz, blob) in &png_blobs {
        let dim_byte: u8 = if *sz >= 256 { 0 } else { *sz as u8 };
        ico.push(dim_byte); // width
        ico.push(dim_byte); // height
        ico.push(0); // color count
        ico.push(0); // reserved
        ico.extend_from_slice(&1u16.to_le_bytes()); // planes
        ico.extend_from_slice(&32u16.to_le_bytes()); // bit count
        ico.extend_from_slice(&(blob.len() as u32).to_le_bytes());
        ico.extend_from_slice(&offset.to_le_bytes());
        offset += blob.len() as u32;
    }
    for (_, blob) in &png_blobs {
        ico.extend_from_slice(blob);
    }

    std::fs::write(assets_dir.join("silt.ico"), ico).map_err(|e| e.to_string())?;
    Ok(())
}
