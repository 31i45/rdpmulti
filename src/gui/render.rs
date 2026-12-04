//! Direct2D / DirectWrite 自绘。没有 WebView、没有 UI 框架，只有窗口、几何与文字。

use windows::core::PCWSTR;
use windows::Win32::Foundation::HWND;
use windows::Win32::Graphics::Direct2D::Common::{
    D2D1_ALPHA_MODE_IGNORE, D2D1_COLOR_F, D2D1_PIXEL_FORMAT, D2D_RECT_F, D2D_SIZE_U,
};
use windows::Win32::Graphics::Direct2D::{
    D2D1CreateFactory, ID2D1Factory, ID2D1HwndRenderTarget, ID2D1SolidColorBrush,
    D2D1_BRUSH_PROPERTIES, D2D1_DRAW_TEXT_OPTIONS_CLIP, D2D1_FACTORY_TYPE_SINGLE_THREADED,
    D2D1_FEATURE_LEVEL_DEFAULT, D2D1_HWND_RENDER_TARGET_PROPERTIES, D2D1_PRESENT_OPTIONS_NONE,
    D2D1_RENDER_TARGET_PROPERTIES, D2D1_RENDER_TARGET_TYPE_DEFAULT, D2D1_RENDER_TARGET_USAGE_NONE,
    D2D1_ROUNDED_RECT,
};
use windows::Win32::Graphics::DirectWrite::{
    DWriteCreateFactory, IDWriteFactory, IDWriteTextFormat, DWRITE_FACTORY_TYPE_SHARED,
    DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_WEIGHT_NORMAL,
    DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_MEASURING_MODE_NATURAL, DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
    DWRITE_PARAGRAPH_ALIGNMENT_NEAR, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_TEXT_ALIGNMENT_LEADING,
    DWRITE_TEXT_ALIGNMENT_TRAILING, DWRITE_TEXT_METRICS, DWRITE_WORD_WRAPPING_NO_WRAP,
    DWRITE_WORD_WRAPPING_WRAP,
};
use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_UNKNOWN;

use super::layout;
use super::theme::{Color, Rt, Theme};
use super::{App, Click, Field, Modal};

struct Formats {
    title: IDWriteTextFormat,
    subtitle: IDWriteTextFormat,
    section: IDWriteTextFormat,
    label: IDWriteTextFormat,
    value: IDWriteTextFormat,
    body_wrap: IDWriteTextFormat,
    button: IDWriteTextFormat,
    caption: IDWriteTextFormat,
    pill: IDWriteTextFormat,
    field: IDWriteTextFormat,
}

pub(crate) struct Renderer {
    d2d: Option<ID2D1Factory>,
    dwrite: Option<IDWriteFactory>,
    target: Option<ID2D1HwndRenderTarget>,
    formats: Option<Formats>,
    size: (u32, u32),
    dpi: f32,
    /// 纯色画刷与渲染目标绑定，按颜色缓存，目标重建时整体丢弃。
    brushes: std::cell::RefCell<std::collections::HashMap<[u32; 4], ID2D1SolidColorBrush>>,
}

impl Renderer {
    pub(crate) fn new() -> Self {
        let d2d: Option<ID2D1Factory> =
            unsafe { D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, None).ok() };
        let dwrite: Option<IDWriteFactory> =
            unsafe { DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED).ok() };
        let formats = match (&dwrite, &d2d) {
            (Some(dw), _) => make_formats(dw),
            _ => None,
        };
        Self {
            d2d,
            dwrite,
            target: None,
            formats,
            size: (0, 0),
            dpi: 0.0,
            brushes: std::cell::RefCell::new(std::collections::HashMap::new()),
        }
    }

    pub(crate) fn invalidate_size(&mut self) {
        self.size = (0, 0);
    }

    fn ensure(&mut self, hwnd: HWND, pixel_w: i32, pixel_h: i32, dpi: f32) {
        if self.d2d.is_none() || self.dwrite.is_none() {
            *self = Renderer::new();
        }
        let Some(d2d) = &self.d2d else { return };
        let w = pixel_w.max(1) as u32;
        let h = pixel_h.max(1) as u32;
        if self.target.is_some() && self.size == (w, h) && (self.dpi - dpi).abs() < 0.01 {
            return;
        }
        let props = D2D1_RENDER_TARGET_PROPERTIES {
            r#type: D2D1_RENDER_TARGET_TYPE_DEFAULT,
            pixelFormat: D2D1_PIXEL_FORMAT {
                format: DXGI_FORMAT_UNKNOWN,
                alphaMode: D2D1_ALPHA_MODE_IGNORE,
            },
            dpiX: dpi * 96.0,
            dpiY: dpi * 96.0,
            usage: D2D1_RENDER_TARGET_USAGE_NONE,
            minLevel: D2D1_FEATURE_LEVEL_DEFAULT,
        };
        let hwnd_props = D2D1_HWND_RENDER_TARGET_PROPERTIES {
            hwnd,
            pixelSize: D2D_SIZE_U {
                width: w,
                height: h,
            },
            presentOptions: D2D1_PRESENT_OPTIONS_NONE,
        };
        match unsafe { d2d.CreateHwndRenderTarget(&props, &hwnd_props) } {
            Ok(t) => {
                self.target = Some(t);
                self.brushes.get_mut().clear();
                self.size = (w, h);
                self.dpi = dpi;
            }
            Err(_) => {
                self.target = None;
                self.brushes.get_mut().clear();
            }
        }
    }

    pub(crate) fn draw(&mut self, app: &mut App) {
        self.ensure(app.hwnd, app.pixel_w, app.pixel_h, app.dpi);
        let dpi = app.dpi.max(0.5);
        let w = app.pixel_w as f32 / dpi;
        let h = app.pixel_h as f32 / dpi;
        let Some(t) = &self.target else { return };
        unsafe {
            t.BeginDraw();
        }
        unsafe {
            t.Clear(Some(&color_f(app.theme.bg)));
        }

        let mut l = layout::main(w, h);
        l.shift_content(app.main_scroll);
        self.draw_header(app, &l);
        self.draw_status_card(app, &l);
        self.draw_actions(app, &l);
        self.draw_account_card(app, &l);
        self.draw_deploy_card(app, &l);
        self.draw_main_scrollbar(app, w, h);
        self.draw_footer(app, &l);
        self.draw_busy(app, w, h);
        if app.modal.is_some() {
            self.draw_modal(app, w, h);
        }
        self.draw_toast(app, w, h);

        if unsafe { t.EndDraw(None, None) }.is_err() {
            self.target = None;
            self.brushes.get_mut().clear();
        }
    }

    fn fmt(&self) -> Option<&Formats> {
        self.formats.as_ref()
    }

    /// 文本在给定宽度下、视口高度之外多出的像素数，用于把滚动量夹紧到末尾。
    pub(crate) fn scroll_max(&self, text: &str, width: f32, height: f32) -> f32 {
        (self.text_height(text, width) - height).max(0.0)
    }

    fn text_height(&self, text: &str, width: f32) -> f32 {
        let (Some(dw), Some(f)) = (&self.dwrite, &self.formats) else {
            return 0.0;
        };
        let wide: Vec<u16> = text.encode_utf16().collect();
        let layout =
            unsafe { dw.CreateTextLayout(&wide, &f.body_wrap, width.max(1.0), 1_000_000.0) };
        let Ok(layout) = layout else { return 0.0 };
        let mut metrics = DWRITE_TEXT_METRICS::default();
        if unsafe { layout.GetMetrics(&mut metrics) }.is_err() {
            return 0.0;
        }
        metrics.height
    }

    fn brush(&self, color: Color) -> Option<ID2D1SolidColorBrush> {
        let key = color.0.map(f32::to_bits);
        if let Some(b) = self.brushes.borrow().get(&key) {
            return Some(b.clone());
        }
        let t = self.target.as_ref()?;
        let brush = unsafe {
            t.CreateSolidColorBrush(
                &color_f(color),
                Some(&D2D1_BRUSH_PROPERTIES {
                    opacity: 1.0,
                    transform: Default::default(),
                }),
            )
            .ok()?
        };
        self.brushes.borrow_mut().insert(key, brush.clone());
        Some(brush)
    }

    fn fill(&self, rt: Rt, color: Color, radius: f32) {
        let Some(t) = &self.target else { return };
        let Some(b) = self.brush(color) else { return };
        let rect = rect_f(rt);
        if radius <= 0.0 {
            unsafe {
                t.FillRectangle(&rect, &b);
            }
        } else if let Some(d2d) = &self.d2d {
            let geom = unsafe {
                d2d.CreateRoundedRectangleGeometry(&D2D1_ROUNDED_RECT {
                    rect,
                    radiusX: radius,
                    radiusY: radius,
                })
            };
            if let Ok(g) = geom {
                unsafe {
                    t.FillGeometry(&g, &b, None);
                }
            }
        }
    }

    fn card(&self, rt: Rt, theme: &Theme, radius: f32) {
        self.fill(rt, theme.border, radius + 1.0);
        self.fill(rt.inset(1.0), theme.card, radius);
    }

    fn text(&self, text: &str, rt: Rt, fmt: &IDWriteTextFormat, color: Color) {
        let Some(t) = &self.target else { return };
        let Some(b) = self.brush(color) else { return };
        let wide: Vec<u16> = text.encode_utf16().collect();
        let rect = rect_f(rt);
        unsafe {
            t.DrawText(
                &wide,
                fmt,
                &rect,
                &b,
                D2D1_DRAW_TEXT_OPTIONS_CLIP,
                DWRITE_MEASURING_MODE_NATURAL,
            );
        }
    }

    fn text_scrolled(
        &self,
        text: &str,
        clip: Rt,
        scroll: f32,
        fmt: &IDWriteTextFormat,
        color: Color,
    ) {
        let Some(t) = &self.target else { return };
        let Some(b) = self.brush(color) else { return };
        let wide: Vec<u16> = text.encode_utf16().collect();
        let clip_f = rect_f(clip);
        let draw = D2D_RECT_F {
            left: clip.x,
            top: clip.y - scroll,
            right: clip.right(),
            bottom: clip.y - scroll + 1_000_000.0,
        };
        unsafe {
            t.PushAxisAlignedClip(
                &clip_f,
                windows::Win32::Graphics::Direct2D::D2D1_ANTIALIAS_MODE_PER_PRIMITIVE,
            );
        }
        unsafe {
            t.DrawText(
                &wide,
                fmt,
                &draw,
                &b,
                D2D1_DRAW_TEXT_OPTIONS_CLIP,
                DWRITE_MEASURING_MODE_NATURAL,
            );
        }
        unsafe {
            t.PopAxisAlignedClip();
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn button(
        &self,
        rt: Rt,
        label: &str,
        fmt: &IDWriteTextFormat,
        theme: &Theme,
        kind: Btn,
        hovered: bool,
        pressed: bool,
        disabled: bool,
    ) {
        let base = match kind {
            Btn::Primary => theme.accent,
            Btn::Secondary => theme.surface2,
            Btn::Danger => theme.surface2,
        };
        let mut fill = base;
        if hovered && !disabled {
            fill = if theme.dark {
                lighten(base, 0.08)
            } else {
                darken(base, 0.04)
            };
        }
        if pressed && !disabled {
            fill = if theme.dark {
                lighten(base, 0.14)
            } else {
                darken(base, 0.08)
            };
        }
        if disabled {
            fill = fill.with_alpha(0.45);
        }
        if matches!(kind, Btn::Secondary | Btn::Danger) {
            self.fill(rt, theme.border, 6.0);
            self.fill(rt.inset(1.0), fill, 5.0);
        } else {
            self.fill(rt, fill, 6.0);
        }
        let color = match kind {
            Btn::Primary => theme.accent_text,
            Btn::Secondary => theme.text,
            Btn::Danger => theme.danger,
        };
        let color = if disabled {
            color.with_alpha(0.55)
        } else {
            color
        };
        self.text(label, rt, fmt, color);
    }

    fn draw_header(&self, app: &App, l: &layout::MainLayout) {
        let Some(f) = self.fmt() else { return };
        self.text("rdpmulti", l.title, &f.title, app.theme.text);
        let sub = if app.status.os_line.is_empty() {
            "正在读取主机信息…"
        } else {
            &app.status.os_line
        };
        self.text(sub, l.subtitle, &f.subtitle, app.theme.muted);

        let (label, color) = app.status.pill(&app.theme);
        self.fill(l.pill, color.with_alpha(0.14), 15.0);
        self.text(&label, l.pill, &f.pill, color);
    }

    fn draw_status_card(&self, app: &App, l: &layout::MainLayout) {
        let Some(f) = self.fmt() else { return };
        self.card(l.card, &app.theme, 8.0);
        let rows = [
            ("系统", app.status.verdict.clone()),
            ("兼容性", app.status.module.clone()),
            ("远程服务", app.status.service.clone()),
            ("多会话补丁", app.status.patch.clone()),
            ("程序安装", app.status.install.clone()),
            ("开机自动应用", app.status.task.clone()),
        ];
        for (i, (key, value)) in rows.iter().enumerate() {
            let row = l.rows[i];
            self.text(
                key,
                Rt::new(row.x, row.y, 92.0, row.h),
                &f.label,
                app.theme.muted,
            );
            let value_rt = Rt::new(row.x + 100.0, row.y, row.w - 100.0, row.h);
            let color = if *key == "多会话补丁" && app.status.patch_ok {
                app.theme.success
            } else {
                app.theme.text
            };
            self.text(value, value_rt, &f.value, color);
            if i + 1 < rows.len() {
                self.fill(
                    Rt::new(row.x, row.bottom() - 1.0, row.w, 1.0),
                    app.theme.divider,
                    0.0,
                );
            }
        }
    }

    fn draw_actions(&self, app: &App, l: &layout::MainLayout) {
        let Some(f) = self.fmt() else { return };
        let dis = app.busy.is_some();
        self.button(
            l.enable,
            "一键启用",
            &f.button,
            &app.theme,
            Btn::Primary,
            app.hover == Some(Click::Enable),
            app.pressed == Some(Click::Enable),
            dis,
        );
        self.button(
            l.check,
            "检查",
            &f.button,
            &app.theme,
            Btn::Secondary,
            app.hover == Some(Click::Check),
            app.pressed == Some(Click::Check),
            dis,
        );
        self.button(
            l.details,
            "详情",
            &f.button,
            &app.theme,
            Btn::Secondary,
            app.hover == Some(Click::Details),
            app.pressed == Some(Click::Details),
            false,
        );
    }

    fn draw_account_card(&self, app: &App, l: &layout::MainLayout) {
        let Some(f) = self.fmt() else { return };
        self.card(l.account, &app.theme, 8.0);
        let account_text_y = if l.compact {
            l.account.y + (l.account.h - 52.0) / 2.0
        } else {
            l.account.y + 16.0
        };
        self.text(
            "远程账户",
            Rt::new(l.account.x + 20.0, account_text_y, 260.0, 26.0),
            &f.section,
            app.theme.text,
        );
        if app.status.targets.is_empty() {
            self.text(
                "启用 RDP、放通防火墙，并创建一个专用测试账户。",
                Rt::new(
                    l.account.x + 20.0,
                    account_text_y + 30.0,
                    l.account.w - 340.0,
                    22.0,
                ),
                &f.subtitle,
                app.theme.muted,
            );
        } else {
            // 宽窗口允许地址换行，窄窗口也至少显示完整的一行；不能再用“等 N 个地址”省略。
            let (target_h, account_gap, target_fmt) = if l.compact {
                (22.0, 52.0, &f.caption)
            } else {
                (38.0, 68.0, &f.body_wrap)
            };
            // 用按钮左侧的实际空白作为文本宽度，避免窄窗口下地址被裁切。
            let target_w = (l.prepare.x - 12.0) - (l.account.x + 20.0);
            self.text(
                &format!("连接：{}", app.status.targets),
                Rt::new(
                    l.account.x + 20.0,
                    account_text_y + 30.0,
                    target_w,
                    target_h,
                ),
                target_fmt,
                app.theme.accent,
            );
            if !app.status.account.is_empty() {
                self.text(
                    &format!("账户：{}", app.status.account),
                    Rt::new(
                        l.account.x + 20.0,
                        account_text_y + account_gap,
                        l.account.w - 340.0,
                        20.0,
                    ),
                    &f.subtitle,
                    app.theme.muted,
                );
            }
        }
        let dis = app.busy.is_some();
        self.button(
            l.prepare,
            "准备远程账户",
            &f.button,
            &app.theme,
            Btn::Secondary,
            app.hover == Some(Click::Prepare),
            app.pressed == Some(Click::Prepare),
            dis,
        );
        self.button(
            l.cleanup,
            "清理环境",
            &f.button,
            &app.theme,
            Btn::Danger,
            app.hover == Some(Click::Cleanup),
            app.pressed == Some(Click::Cleanup),
            dis,
        );
    }

    fn draw_deploy_card(&self, app: &App, l: &layout::MainLayout) {
        let Some(f) = self.fmt() else { return };
        self.card(l.deploy, &app.theme, 8.0);
        let deploy_text_y = if l.compact {
            l.deploy.y + (l.deploy.h - 52.0) / 2.0
        } else {
            l.deploy.y + 16.0
        };
        self.text(
            "部署",
            Rt::new(l.deploy.x + 20.0, deploy_text_y, 260.0, 26.0),
            &f.section,
            app.theme.text,
        );
        self.text(
            "安装到 Program Files，并注册 SYSTEM 开机任务；补丁只修改运行中内存。",
            Rt::new(
                l.deploy.x + 20.0,
                deploy_text_y + 30.0,
                l.deploy.w - 220.0,
                22.0,
            ),
            &f.subtitle,
            app.theme.muted,
        );
        let dis = app.busy.is_some();
        self.button(
            l.uninstall,
            "卸载",
            &f.button,
            &app.theme,
            Btn::Danger,
            app.hover == Some(Click::Uninstall),
            app.pressed == Some(Click::Uninstall),
            dis,
        );
    }

    fn draw_footer(&self, app: &App, l: &layout::MainLayout) {
        let Some(f) = self.fmt() else { return };
        let text = if let Some(b) = &app.busy {
            format!("正在执行：{} · {}", b.label, b.step)
        } else if app.preview {
            format!(
                "v{} · 预览模式（不执行系统修改）",
                env!("CARGO_PKG_VERSION")
            )
        } else {
            format!(
                "v{} · 安装会写入 Program Files 与开机任务；补丁只修改运行中内存",
                env!("CARGO_PKG_VERSION")
            )
        };
        self.text(
            &text,
            Rt::new(l.footer.x, l.footer.y, l.footer.w - 200.0, l.footer.h),
            &f.caption,
            app.theme.muted,
        );
        let disclaimer_color = if app.hover == Some(Click::Disclaimer) {
            app.theme.text
        } else {
            app.theme.muted
        };
        self.text("免责声明", l.disclaimer, &f.caption, disclaimer_color);
        let log_color = if app.hover == Some(Click::Log) {
            app.theme.text
        } else {
            app.theme.muted
        };
        self.text("操作记录", l.log, &f.caption, log_color);
    }

    fn draw_main_scrollbar(&self, app: &App, w: f32, h: f32) {
        let l = layout::main(w, h);
        let max = l.content_scroll_max();
        if max <= 0.5 {
            return;
        }
        let track_y = 70.0;
        let track_h = (l.footer.y - track_y - 8.0).max(0.0);
        if track_h < 24.0 {
            return;
        }
        let x = w - 8.0;
        self.fill(Rt::new(x, track_y, 3.0, track_h), app.theme.border, 1.5);
        let view = track_h / (track_h + max);
        let thumb_h = (track_h * view).clamp(28.0, track_h);
        let progress = (app.main_scroll / max).clamp(0.0, 1.0);
        let thumb_y = track_y + progress * (track_h - thumb_h);
        self.fill(
            Rt::new(x - 1.0, thumb_y, 5.0, thumb_h),
            app.theme.muted,
            2.5,
        );
    }

    fn draw_busy(&self, app: &App, w: f32, h: f32) {
        if app.busy.is_none() {
            return;
        }
        let seg_w = (w * 0.22).max(120.0);
        let phase = (app.spin % 90) as f32 / 90.0;
        let x = phase * (w - seg_w);
        self.fill(Rt::new(x, h - 3.0, seg_w, 3.0), app.theme.accent, 1.5);
    }

    fn draw_toast(&self, app: &App, w: f32, h: f32) {
        let Some(toast) = &app.toast else { return };
        // 弹窗有自己的信息层级，避免 toast 覆盖弹窗按钮造成误点。
        if app.modal.is_some() {
            return;
        }
        if std::time::Instant::now() >= toast.until {
            return;
        }
        let Some(f) = self.fmt() else { return };
        let max_w = (w - 96.0).clamp(260.0, 560.0);
        let th = (self.text_height(&toast.text, max_w - 38.0) + 20.0).clamp(54.0, 200.0);
        let rt = Rt::new((w - max_w) / 2.0, (h - th - 34.0).max(8.0), max_w, th);
        // 与主界面、弹窗一致：浅色/深色卡片 + 边框 + 左侧状态色条。
        self.fill(rt, app.theme.border, 12.0);
        self.fill(rt.inset(1.0), app.theme.card, 11.0);
        let accent = if toast.error {
            app.theme.danger
        } else {
            app.theme.success
        };
        self.fill(
            Rt::new(rt.x + 12.0, rt.y + 12.0, 3.0, th - 24.0),
            accent,
            1.5,
        );
        self.text(
            &toast.text,
            Rt::new(rt.x + 24.0, rt.y + 10.0, max_w - 38.0, th - 20.0),
            &f.body_wrap,
            if toast.error {
                app.theme.danger
            } else {
                app.theme.text
            },
        );
    }

    /// 内容超出视口时在卡片右侧画一个细滚动条，提示还有内容。
    fn draw_modal_scrollbar(&self, app: &App, card: Rt, body: Rt, modal: &Modal) {
        let log_text;
        let (text, scroll) = match modal {
            Modal::Consent { scroll, .. } => (super::DISCLAIMER, *scroll),
            Modal::Details { text, scroll, .. } => (text.as_str(), *scroll),
            Modal::Message { body, scroll, .. } => (body.as_str(), *scroll),
            Modal::Confirm { body, scroll, .. } => (body.as_str(), *scroll),
            Modal::Log { scroll } => {
                log_text = if app.log.is_empty() {
                    "本次运行还没有操作记录。".to_string()
                } else {
                    app.log.join("\n")
                };
                (log_text.as_str(), *scroll)
            }
            Modal::Account { .. } => return,
        };
        let max = self.scroll_max(text, body.w, body.h);
        if max <= 0.0 || body.h <= 8.0 {
            return;
        }
        let track = Rt::new(card.right() - 14.0, body.y + 2.0, 3.0, body.h - 4.0);
        let thumb_h = (track.h * body.h / (body.h + max)).max(24.0).min(track.h);
        let y = track.y + (scroll / max).clamp(0.0, 1.0) * (track.h - thumb_h);
        self.fill(
            Rt::new(track.x, y, 3.0, thumb_h),
            app.theme.muted.with_alpha(0.5),
            1.5,
        );
    }

    fn draw_modal(&self, app: &App, w: f32, h: f32) {
        let Some(modal) = &app.modal else { return };
        let Some(f) = self.fmt() else { return };
        self.fill(Rt::new(0.0, 0.0, w, h), app.theme.scrim, 0.0);
        let l = layout::modal(modal.kind(), w, h);
        self.card(l.card, &app.theme, 10.0);

        let (title, primary, secondary) = match modal {
            Modal::Message { title, .. } => (title.as_str(), "知道了", None),
            Modal::Consent { .. } => ("免责声明", "继续", Some("取消")),
            Modal::Confirm { title, .. } => (title.as_str(), "确认", Some("取消")),
            Modal::Account { .. } => ("准备远程账户", "准备账户", Some("取消")),
            Modal::Details { title, .. } => (title.as_str(), "关闭", None),
            Modal::Log { .. } => ("操作记录", "关闭", None),
        };
        let title_color = match modal {
            Modal::Details { error: true, .. } => app.theme.danger,
            _ => app.theme.text,
        };
        self.text(title, l.title, &f.section, title_color);

        match modal {
            Modal::Message {
                body,
                error,
                scroll,
                ..
            } => {
                let color = if *error {
                    app.theme.danger
                } else {
                    app.theme.text
                };
                self.text_scrolled(body, l.body, *scroll, &f.body_wrap, color);
            }
            Modal::Consent { scroll, .. } => {
                self.text_scrolled(
                    super::DISCLAIMER,
                    l.body,
                    *scroll,
                    &f.body_wrap,
                    app.theme.text,
                );
            }
            Modal::Confirm { body, scroll, .. } => {
                self.text_scrolled(body, l.body, *scroll, &f.body_wrap, app.theme.text);
            }
            Modal::Details { text, scroll, .. } => {
                self.text_scrolled(text, l.body, *scroll, &f.body_wrap, app.theme.text);
            }
            Modal::Log { scroll } => {
                let text = if app.log.is_empty() {
                    "本次运行还没有操作记录。".to_string()
                } else {
                    app.log.join("\n")
                };
                self.text_scrolled(&text, l.body, *scroll, &f.body_wrap, app.theme.text);
            }
            Modal::Account {
                name,
                password,
                confirm,
                focus,
                error,
                existing,
                ours,
            } => {
                self.text("账户名", l.label_name, &f.caption, app.theme.muted);
                self.field(
                    l.field_name,
                    name,
                    false,
                    *focus == Field::Name,
                    &app.theme,
                    &f.field,
                );
                let password_label = if *existing && *ours {
                    "新密码（留空则保持不变）"
                } else if *existing {
                    "密码（既有账户不可修改）"
                } else {
                    "密码"
                };
                self.text(
                    password_label,
                    l.label_password,
                    &f.caption,
                    app.theme.muted,
                );
                self.field(
                    l.field_password,
                    password,
                    true,
                    *focus == Field::Password,
                    &app.theme,
                    &f.field,
                );
                self.text("确认密码", l.label_confirm, &f.caption, app.theme.muted);
                self.field(
                    l.field_confirm,
                    confirm,
                    true,
                    *focus == Field::Confirm,
                    &app.theme,
                    &f.field,
                );
                let hint = if let Some(e) = error {
                    e.as_str()
                } else if *existing && *ours {
                    "账户已存在，将直接使用。填写新密码可重置，留空则保持不变。"
                } else if *existing {
                    "账户已存在且不是本工具创建的，将只加入远程桌面用户组，不修改其密码。"
                } else {
                    "密码需满足本机密码策略；账户仅用于远程桌面测试。"
                };
                let color = if error.is_some() {
                    app.theme.danger
                } else {
                    app.theme.muted
                };
                // 极矮工作区只给提示留一行；用不换行的 caption 保证不会压到按钮。
                let hint_fmt = if l.account_tiny {
                    &f.caption
                } else {
                    &f.body_wrap
                };
                self.text(hint, l.hint, hint_fmt, color);
            }
        }

        self.draw_modal_scrollbar(app, l.card, l.body, modal);

        let primary_hover = app.hover == Some(Click::ModalPrimary);
        let primary_pressed = app.pressed == Some(Click::ModalPrimary);
        let danger = matches!(modal, Modal::Confirm { danger: true, .. });
        self.button(
            l.primary,
            primary,
            &f.button,
            &app.theme,
            if danger { Btn::Danger } else { Btn::Primary },
            primary_hover,
            primary_pressed,
            false,
        );
        if let Some(label) = secondary {
            self.button(
                l.secondary,
                label,
                &f.button,
                &app.theme,
                Btn::Secondary,
                app.hover == Some(Click::ModalSecondary),
                app.pressed == Some(Click::ModalSecondary),
                false,
            );
        }
    }

    fn field(
        &self,
        rt: Rt,
        text: &str,
        masked: bool,
        focused: bool,
        theme: &Theme,
        fmt: &IDWriteTextFormat,
    ) {
        self.fill(rt, if focused { theme.accent } else { theme.border }, 6.0);
        self.fill(rt.inset(1.0), theme.surface2, 5.0);
        let shown = if masked {
            "●".repeat(text.chars().count())
        } else {
            text.to_string()
        };
        let color = if shown.is_empty() {
            theme.muted
        } else {
            theme.text
        };
        let inner = Rt::new(rt.x + 12.0, rt.y, rt.w - 24.0, rt.h);
        self.text(&shown, inner, fmt, color);
        if focused {
            let x = rt.x + 12.0 + (shown.chars().count() as f32 * 7.6).min(rt.w - 28.0);
            self.fill(
                Rt::new(x, rt.y + 10.0, 1.5, rt.h - 20.0),
                theme.accent,
                0.75,
            );
        }
    }
}

enum Btn {
    Primary,
    Secondary,
    Danger,
}

fn make_formats(dw: &IDWriteFactory) -> Option<Formats> {
    let family = wide("Segoe UI Variable Text");
    let locale = wide("zh-CN");
    let f = |size: f32,
             weight: windows::Win32::Graphics::DirectWrite::DWRITE_FONT_WEIGHT,
             align: windows::Win32::Graphics::DirectWrite::DWRITE_TEXT_ALIGNMENT,
             para: windows::Win32::Graphics::DirectWrite::DWRITE_PARAGRAPH_ALIGNMENT,
             wrap: windows::Win32::Graphics::DirectWrite::DWRITE_WORD_WRAPPING|
     -> Option<IDWriteTextFormat> {
        unsafe {
            let fmt = dw
                .CreateTextFormat(
                    PCWSTR(family.as_ptr()),
                    None,
                    weight,
                    DWRITE_FONT_STYLE_NORMAL,
                    DWRITE_FONT_STRETCH_NORMAL,
                    size,
                    PCWSTR(locale.as_ptr()),
                )
                .ok()?;
            let _ = fmt.SetTextAlignment(align);
            let _ = fmt.SetParagraphAlignment(para);
            let _ = fmt.SetWordWrapping(wrap);
            Some(fmt)
        }
    };

    Some(Formats {
        title: f(
            26.0,
            DWRITE_FONT_WEIGHT_SEMI_BOLD,
            DWRITE_TEXT_ALIGNMENT_LEADING,
            DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
            DWRITE_WORD_WRAPPING_NO_WRAP,
        )?,
        subtitle: f(
            12.5,
            DWRITE_FONT_WEIGHT_NORMAL,
            DWRITE_TEXT_ALIGNMENT_LEADING,
            DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
            DWRITE_WORD_WRAPPING_NO_WRAP,
        )?,
        section: f(
            15.0,
            DWRITE_FONT_WEIGHT_SEMI_BOLD,
            DWRITE_TEXT_ALIGNMENT_LEADING,
            DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
            DWRITE_WORD_WRAPPING_NO_WRAP,
        )?,
        label: f(
            12.5,
            DWRITE_FONT_WEIGHT_NORMAL,
            DWRITE_TEXT_ALIGNMENT_LEADING,
            DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
            DWRITE_WORD_WRAPPING_NO_WRAP,
        )?,
        value: f(
            13.0,
            DWRITE_FONT_WEIGHT_NORMAL,
            DWRITE_TEXT_ALIGNMENT_TRAILING,
            DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
            DWRITE_WORD_WRAPPING_NO_WRAP,
        )?,
        body_wrap: f(
            13.0,
            DWRITE_FONT_WEIGHT_NORMAL,
            DWRITE_TEXT_ALIGNMENT_LEADING,
            DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
            DWRITE_WORD_WRAPPING_WRAP,
        )?,
        button: f(
            13.5,
            DWRITE_FONT_WEIGHT_SEMI_BOLD,
            DWRITE_TEXT_ALIGNMENT_CENTER,
            DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
            DWRITE_WORD_WRAPPING_NO_WRAP,
        )?,
        caption: f(
            11.5,
            DWRITE_FONT_WEIGHT_NORMAL,
            DWRITE_TEXT_ALIGNMENT_LEADING,
            DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
            DWRITE_WORD_WRAPPING_NO_WRAP,
        )?,
        pill: f(
            12.0,
            DWRITE_FONT_WEIGHT_SEMI_BOLD,
            DWRITE_TEXT_ALIGNMENT_CENTER,
            DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
            DWRITE_WORD_WRAPPING_NO_WRAP,
        )?,
        field: f(
            13.0,
            DWRITE_FONT_WEIGHT_NORMAL,
            DWRITE_TEXT_ALIGNMENT_LEADING,
            DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
            DWRITE_WORD_WRAPPING_NO_WRAP,
        )?,
    })
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn rect_f(rt: Rt) -> D2D_RECT_F {
    D2D_RECT_F {
        left: rt.x,
        top: rt.y,
        right: rt.right(),
        bottom: rt.bottom(),
    }
}

fn color_f(c: Color) -> D2D1_COLOR_F {
    D2D1_COLOR_F {
        r: c.0[0],
        g: c.0[1],
        b: c.0[2],
        a: c.0[3],
    }
}

fn lighten(c: Color, f: f32) -> Color {
    Color([
        (c.0[0] + (1.0 - c.0[0]) * f).min(1.0),
        (c.0[1] + (1.0 - c.0[1]) * f).min(1.0),
        (c.0[2] + (1.0 - c.0[2]) * f).min(1.0),
        c.0[3],
    ])
}

fn darken(c: Color, f: f32) -> Color {
    Color([
        (c.0[0] * (1.0 - f)).max(0.0),
        (c.0[1] * (1.0 - f)).max(0.0),
        (c.0[2] * (1.0 - f)).max(0.0),
        c.0[3],
    ])
}
