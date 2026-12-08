//! Dark-glass design system helpers for Silt's native GPU dashboard (`iced 0.14`).
//! Features macOS/Linear-style floating hover scrollbars, typographic hierarchy,
//! subtle card elevation shadows, and dual-layer storage visualization bars.

use iced::font::{Font, Weight};
use iced::widget::{button, column, container, row, scrollable, space, text, toggler};
use iced::{Alignment, Background, Border, Color, Element, Length, Padding, Shadow, Vector};
use silt_protocol::{HealthLevel, SafetyTier};

pub const BG_CANVAS: Color = Color::from_rgb(0.039, 0.055, 0.086); // #0A0E16
pub const BG_SURFACE: Color = Color::from_rgb(0.071, 0.098, 0.145); // #121925
pub const BG_ELEVATED: Color = Color::from_rgb(0.098, 0.133, 0.196); // #192232
pub const BORDER_HAIRLINE: Color = Color::from_rgb(0.145, 0.196, 0.278); // #253247
pub const BORDER_SUBTLE: Color = Color::from_rgb(0.118, 0.161, 0.231); // #1E293B

pub const TEXT_PRIMARY: Color = Color::from_rgb(0.941, 0.957, 0.984); // #F0F4FB
pub const TEXT_SECONDARY: Color = Color::from_rgb(0.588, 0.663, 0.769); // #96A9C4
pub const TEXT_MUTED: Color = Color::from_rgb(0.412, 0.478, 0.576); // #697A93

pub const ACCENT_CYAN: Color = Color::from_rgb(0.220, 0.741, 0.973); // #38BDF8
pub const COLOR_SAFE: Color = Color::from_rgb(0.204, 0.827, 0.600); // #34D399
pub const COLOR_WARN: Color = Color::from_rgb(0.984, 0.749, 0.141); // #FBBF24
pub const COLOR_CRIT: Color = Color::from_rgb(0.973, 0.443, 0.443); // #F87171
pub const COLOR_BLOAT: Color = Color::from_rgb(0.753, 0.518, 0.988); // #C084FC

pub const FONT_SEMIBOLD: Font = Font {
    weight: Weight::Semibold,
    ..Font::DEFAULT
};

pub const FONT_BOLD: Font = Font {
    weight: Weight::Bold,
    ..Font::DEFAULT
};

pub fn health_color(level: HealthLevel) -> Color {
    match level {
        HealthLevel::Healthy => COLOR_SAFE,
        HealthLevel::Warning => COLOR_WARN,
        HealthLevel::Critical => COLOR_CRIT,
    }
}

pub fn tier_color(tier: SafetyTier) -> Color {
    match tier {
        SafetyTier::Safe => COLOR_SAFE,
        SafetyTier::Review => COLOR_WARN,
        SafetyTier::Protected => COLOR_CRIT,
    }
}

pub fn with_alpha(c: Color, a: f32) -> Color {
    Color { a, ..c }
}

pub fn card_shadow() -> Shadow {
    Shadow {
        color: with_alpha(Color::BLACK, 0.28),
        offset: Vector::new(0.0, 4.0),
        blur_radius: 14.0,
    }
}

pub fn card<'a, M: 'a>(content: impl Into<Element<'a, M>>) -> container::Container<'a, M> {
    container(content)
        .padding(Padding::from([15, 18]))
        .style(|_| container::Style {
            background: Some(Background::Color(BG_SURFACE)),
            border: Border {
                color: BORDER_SUBTLE,
                width: 1.0,
                radius: 12.0.into(),
            },
            shadow: card_shadow(),
            ..Default::default()
        })
}

pub fn status_dot<'a, M: 'a>(color: Color, size: f32) -> Element<'a, M> {
    container(space())
        .width(Length::Fixed(size))
        .height(Length::Fixed(size))
        .style(move |_| container::Style {
            background: Some(Background::Color(color)),
            border: Border {
                radius: 999.0.into(),
                ..Default::default()
            },
            ..Default::default()
        })
        .into()
}

/// Compact horizontal usage bar for host fixed volumes.
pub fn mini_usage_bar<'a, M: 'a>(
    used_bytes: u64,
    total_bytes: u64,
    fill_color: Color,
) -> Element<'a, M> {
    let total = total_bytes.max(1);
    let used_p = (((used_bytes as f64 / total as f64) * 1000.0).round() as u16).clamp(15, 1000);
    let free_p = 1000u16.saturating_sub(used_p);

    let mut segs: Vec<Element<'a, M>> = vec![
        container(text(""))
            .width(Length::FillPortion(used_p))
            .height(Length::Fixed(6.0))
            .style(move |_| container::Style {
                background: Some(Background::Color(fill_color)),
                border: Border {
                    radius: 3.0.into(),
                    ..Default::default()
                },
                ..Default::default()
            })
            .into(),
    ];
    if free_p > 0 {
        segs.push(
            container(text(""))
                .width(Length::FillPortion(free_p))
                .height(Length::Fixed(6.0))
                .into(),
        );
    }

    container(row(segs).align_y(Alignment::Center))
        .width(Length::Fixed(96.0))
        .style(|_| container::Style {
            background: Some(Background::Color(BG_ELEVATED)),
            border: Border {
                color: BORDER_SUBTLE,
                width: 1.0,
                radius: 4.0.into(),
            },
            ..Default::default()
        })
        .into()
}

pub fn kpi_tile<'a, M: 'a>(
    label: &'a str,
    value: String,
    subtitle: String,
    accent: Color,
    emphasize_value: bool,
) -> Element<'a, M> {
    let val_color = if emphasize_value {
        accent
    } else {
        TEXT_PRIMARY
    };
    container(
        column![
            row![
                status_dot(accent, 7.0),
                text(label).size(11).font(FONT_SEMIBOLD).color(TEXT_MUTED),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
            text(value).size(20).font(FONT_BOLD).color(val_color),
            text(subtitle).size(11).color(TEXT_SECONDARY),
        ]
        .spacing(4),
    )
    .padding(Padding::from([11, 14]))
    .width(Length::FillPortion(1))
    .style(move |_| container::Style {
        background: Some(Background::Color(BG_SURFACE)),
        border: Border {
            color: BORDER_SUBTLE,
            width: 1.0,
            radius: 11.0.into(),
        },
        shadow: card_shadow(),
        ..Default::default()
    })
    .into()
}

pub fn hairline<'a, M: 'a>() -> Element<'a, M> {
    container(space())
        .width(Length::Fill)
        .height(Length::Fixed(1.0))
        .style(|_| container::Style {
            background: Some(Background::Color(BORDER_SUBTLE)),
            ..Default::default()
        })
        .into()
}

pub fn pill<'a, M: 'a>(label: impl Into<String>, color: Color) -> Element<'a, M> {
    container(text(label.into()).size(11).font(FONT_SEMIBOLD).color(color))
        .padding(Padding::from([3, 9]))
        .style(move |_| container::Style {
            background: Some(Background::Color(with_alpha(color, 0.14))),
            border: Border {
                color: with_alpha(color, 0.38),
                width: 1.0,
                radius: 999.0.into(),
            },
            ..Default::default()
        })
        .into()
}

#[derive(Debug, Clone, Copy)]
pub enum BtnKind {
    Primary,
    Success,
    Warning,
    Ghost,
    NavActive,
    NavIdle,
}

pub fn action_btn<'a, M: Clone + 'a>(
    label: &'a str,
    kind: BtnKind,
    on_press: Option<M>,
) -> Element<'a, M> {
    let (bg, fg, border) = match kind {
        BtnKind::Primary => (
            with_alpha(ACCENT_CYAN, 0.18),
            ACCENT_CYAN,
            with_alpha(ACCENT_CYAN, 0.48),
        ),
        BtnKind::Success => (
            with_alpha(COLOR_SAFE, 0.18),
            COLOR_SAFE,
            with_alpha(COLOR_SAFE, 0.48),
        ),
        BtnKind::Warning => (
            with_alpha(COLOR_WARN, 0.18),
            COLOR_WARN,
            with_alpha(COLOR_WARN, 0.48),
        ),
        BtnKind::Ghost => (BG_ELEVATED, TEXT_PRIMARY, BORDER_HAIRLINE),
        BtnKind::NavActive => (
            with_alpha(ACCENT_CYAN, 0.18),
            TEXT_PRIMARY,
            with_alpha(ACCENT_CYAN, 0.55),
        ),
        BtnKind::NavIdle => (Color::TRANSPARENT, TEXT_SECONDARY, Color::TRANSPARENT),
    };
    let mut b = button(
        text(label)
            .size(12)
            .font(FONT_SEMIBOLD)
            .color(if on_press.is_some() { fg } else { TEXT_MUTED }),
    )
    .padding(Padding::from([7, 14]))
    .style(move |_, status| {
        let hovered = matches!(status, button::Status::Hovered);
        let pressed = matches!(status, button::Status::Pressed);
        let eff_bg = if pressed {
            with_alpha(fg, 0.28)
        } else if hovered {
            match kind {
                BtnKind::NavIdle => with_alpha(BG_ELEVATED, 0.85),
                _ => with_alpha(fg, 0.24),
            }
        } else {
            bg
        };
        button::Style {
            background: Some(Background::Color(eff_bg)),
            text_color: fg,
            border: Border {
                color: border,
                width: 1.0,
                radius: 8.0.into(),
            },
            ..Default::default()
        }
    });
    if let Some(msg) = on_press {
        b = b.on_press(msg);
    }
    b.into()
}

/// Sleek macOS / Linear-style floating overlay scrollbar:
/// completely invisible (`Color::TRANSPARENT`) when mouse is outside, smoothly fades in on hover/drag,
/// with zero opaque rail gutter.
pub fn floating_scrollable<'a, M: 'a>(content: impl Into<Element<'a, M>>) -> Element<'a, M> {
    let vbar = scrollable::Scrollbar::new()
        .width(5)
        .scroller_width(5)
        .margin(2);

    scrollable(container(content).padding(Padding {
        top: 0.0,
        right: 4.0,
        bottom: 8.0,
        left: 0.0,
    }))
    .direction(scrollable::Direction::Vertical(vbar))
    .width(Length::Fill)
    .height(Length::Fill)
    .style(|_theme, status| {
        let scroller_color = match status {
            scrollable::Status::Active { .. } => Color::TRANSPARENT,
            scrollable::Status::Hovered {
                is_vertical_scrollbar_hovered: true,
                ..
            } => with_alpha(TEXT_SECONDARY, 0.85),
            scrollable::Status::Hovered { .. } => with_alpha(TEXT_MUTED, 0.45),
            scrollable::Status::Dragged { .. } => with_alpha(ACCENT_CYAN, 0.92),
        };
        let rail = scrollable::Rail {
            background: None,
            border: Border::default(),
            scroller: scrollable::Scroller {
                background: scroller_color.into(),
                border: Border {
                    radius: 999.0.into(),
                    ..Default::default()
                },
            },
        };
        scrollable::Style {
            container: container::Style::default(),
            vertical_rail: rail,
            horizontal_rail: rail,
            gap: None,
            auto_scroll: scrollable::AutoScroll {
                background: BG_ELEVATED.into(),
                border: Border {
                    color: BORDER_HAIRLINE,
                    width: 1.0,
                    radius: 999.0.into(),
                },
                shadow: Shadow::default(),
                icon: TEXT_PRIMARY,
            },
        }
    })
    .into()
}

/// Clean macOS/Linear-style setting row with title + subtitle on left and custom toggler on right.
pub fn setting_toggle_row<'a, M: 'a>(
    title: &'a str,
    subtitle: &'a str,
    value: bool,
    on_toggle: impl Fn(bool) -> M + 'a,
) -> Element<'a, M> {
    let ctrl = toggler(value)
        .size(20)
        .on_toggle(on_toggle)
        .style(|_theme, status| {
            let (bg, border, fg) = match status {
                toggler::Status::Active { is_toggled } => {
                    if is_toggled {
                        (ACCENT_CYAN, ACCENT_CYAN, Color::WHITE)
                    } else {
                        (BG_ELEVATED, BORDER_HAIRLINE, TEXT_SECONDARY)
                    }
                }
                toggler::Status::Hovered { is_toggled } => {
                    if is_toggled {
                        (with_alpha(ACCENT_CYAN, 0.85), ACCENT_CYAN, Color::WHITE)
                    } else {
                        (BG_ELEVATED, TEXT_MUTED, TEXT_PRIMARY)
                    }
                }
                toggler::Status::Disabled { .. } => (BG_SURFACE, BORDER_SUBTLE, TEXT_MUTED),
            };
            toggler::Style {
                background: bg.into(),
                background_border_width: 1.0,
                background_border_color: border,
                foreground: fg.into(),
                foreground_border_width: 0.0,
                foreground_border_color: Color::TRANSPARENT,
                text_color: Some(TEXT_PRIMARY),
                border_radius: Some(999.0.into()),
                padding_ratio: 0.16,
            }
        });

    row![
        column![
            text(title).size(13).font(FONT_SEMIBOLD).color(TEXT_PRIMARY),
            text(subtitle).size(11).color(TEXT_MUTED),
        ]
        .spacing(2)
        .width(Length::Fill),
        space().width(16),
        ctrl,
    ]
    .align_y(Alignment::Center)
    .width(Length::Fill)
    .into()
}

/// 3-segment dual-layer bar: `[Guest Actual Used | VHDX Bloat | Host Free]`.
pub fn dual_layer_bar<'a, M: 'a>(guest_used: u64, bloat: u64, host_free: u64) -> Element<'a, M> {
    let total = guest_used
        .saturating_add(bloat)
        .saturating_add(host_free)
        .max(1);
    let to_portion = |v: u64| -> u16 {
        if v == 0 {
            0
        } else {
            (((v as f64 / total as f64) * 1000.0).round() as u16).max(10)
        }
    };
    let p_used = to_portion(guest_used);
    let p_bloat = to_portion(bloat);
    let p_free = to_portion(host_free).max(1);

    let mut segs: Vec<Element<'a, M>> = Vec::new();
    if p_used > 0 {
        segs.push(
            container(text(""))
                .width(Length::FillPortion(p_used))
                .height(Length::Fixed(10.0))
                .style(|_| container::Style {
                    background: Some(Background::Color(ACCENT_CYAN)),
                    ..Default::default()
                })
                .into(),
        );
    }
    if p_bloat > 0 {
        segs.push(
            container(text(""))
                .width(Length::FillPortion(p_bloat))
                .height(Length::Fixed(10.0))
                .style(|_| container::Style {
                    background: Some(Background::Color(COLOR_BLOAT)),
                    ..Default::default()
                })
                .into(),
        );
    }
    segs.push(
        container(text(""))
            .width(Length::FillPortion(p_free))
            .height(Length::Fixed(10.0))
            .style(|_| container::Style {
                background: Some(Background::Color(with_alpha(COLOR_SAFE, 0.38))),
                ..Default::default()
            })
            .into(),
    );

    container(row(segs).align_y(Alignment::Center))
        .width(Length::Fill)
        .style(|_| container::Style {
            background: Some(Background::Color(BG_ELEVATED)),
            border: Border {
                color: BORDER_HAIRLINE,
                width: 1.0,
                radius: 5.0.into(),
            },
            ..Default::default()
        })
        .into()
}
