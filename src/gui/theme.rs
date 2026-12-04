//! Win11 原生质感：系统明暗主题、Segoe UI Variable、克制的中性色与单一强调色。

#[derive(Clone, Copy)]
pub struct Color(pub [f32; 4]);

impl Color {
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self([r as f32 / 255.0, g as f32 / 255.0, b as f32 / 255.0, 1.0])
    }
    pub const fn rgba(r: u8, g: u8, b: u8, a: f32) -> Self {
        Self([r as f32 / 255.0, g as f32 / 255.0, b as f32 / 255.0, a])
    }
    pub fn with_alpha(self, a: f32) -> Self {
        Self([self.0[0], self.0[1], self.0[2], a])
    }
}

pub struct Theme {
    pub dark: bool,
    pub bg: Color,
    pub card: Color,
    pub border: Color,
    pub text: Color,
    pub muted: Color,
    pub accent: Color,
    pub accent_text: Color,
    pub success: Color,
    pub warning: Color,
    pub danger: Color,
    pub divider: Color,
    pub surface2: Color,
    pub scrim: Color,
}

impl Theme {
    pub fn from_system() -> Self {
        let light = crate::win::sys::apps_use_light_theme();
        if light {
            Self {
                dark: false,
                bg: Color::rgb(243, 243, 243),
                card: Color::rgb(255, 255, 255),
                border: Color::rgb(229, 229, 229),
                text: Color::rgb(26, 26, 26),
                muted: Color::rgb(107, 107, 107),
                accent: Color::rgb(0, 103, 192),
                accent_text: Color::rgb(255, 255, 255),
                success: Color::rgb(15, 123, 15),
                warning: Color::rgb(157, 93, 0),
                danger: Color::rgb(196, 43, 28),
                divider: Color::rgb(237, 237, 237),
                surface2: Color::rgb(247, 247, 247),
                scrim: Color::rgba(0, 0, 0, 0.32),
            }
        } else {
            Self {
                dark: true,
                bg: Color::rgb(32, 32, 32),
                card: Color::rgb(43, 43, 43),
                border: Color::rgb(58, 58, 58),
                text: Color::rgb(255, 255, 255),
                muted: Color::rgb(160, 160, 160),
                accent: Color::rgb(96, 205, 255),
                accent_text: Color::rgb(0, 26, 38),
                success: Color::rgb(108, 203, 95),
                warning: Color::rgb(252, 225, 0),
                danger: Color::rgb(255, 153, 164),
                divider: Color::rgb(51, 51, 51),
                surface2: Color::rgb(38, 38, 38),
                scrim: Color::rgba(0, 0, 0, 0.48),
            }
        }
    }
}

/// 逻辑坐标矩形（DIP）。
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Rt {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl Rt {
    pub const fn new(x: f32, y: f32, w: f32, h: f32) -> Self {
        Self { x, y, w, h }
    }
    pub fn contains(&self, x: f32, y: f32) -> bool {
        x >= self.x && x <= self.x + self.w && y >= self.y && y <= self.y + self.h
    }
    pub fn inset(&self, d: f32) -> Self {
        Self {
            x: self.x + d,
            y: self.y + d,
            w: (self.w - d * 2.0).max(0.0),
            h: (self.h - d * 2.0).max(0.0),
        }
    }
    pub fn right(&self) -> f32 {
        self.x + self.w
    }
    pub fn bottom(&self) -> f32 {
        self.y + self.h
    }
}
