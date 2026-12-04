//! 所有版式在这里计算一次，渲染与命中测试共用，保证像素契约一致。

use super::theme::Rt;
use super::ModalKind;

const MARGIN: f32 = 32.0;
const CONTENT_MAX: f32 = 980.0;
/// 低于该高度时主内容固定按该高度排布并整体滚动，避免控件互相覆盖。
const CONTENT_MIN_H: f32 = 440.0;

pub struct MainLayout {
    pub compact: bool,
    pub title: Rt,
    pub subtitle: Rt,
    pub pill: Rt,
    pub card: Rt,
    pub rows: [Rt; 6],
    pub enable: Rt,
    pub check: Rt,
    pub details: Rt,
    pub account: Rt,
    pub prepare: Rt,
    pub cleanup: Rt,
    pub deploy: Rt,
    pub uninstall: Rt,
    pub footer: Rt,
    pub log: Rt,
    pub disclaimer: Rt,
}

pub fn main(w: f32, h: f32) -> MainLayout {
    let lh = h.max(CONTENT_MIN_H);
    let compact = lh < 700.0;
    let content_w = (w - MARGIN * 2.0).min(CONTENT_MAX);
    let x = ((w - content_w) / 2.0).max(MARGIN);

    let (
        title_y,
        sub_y,
        pill_y,
        pill_w,
        card_y,
        card_h,
        row_y,
        row_h,
        actions_y,
        act_h,
        account_y,
        small_h,
        deploy_y,
        small_btn_h,
        enable_w,
        check_w,
        details_w,
    ) = if compact {
        let extra = (lh - 560.0).clamp(0.0, 140.0);
        // 小屏 / 高缩放下工作区可能不足 620 DIP，按比例压缩；再低则整体滚动。
        let shrink = (560.0 - lh).clamp(0.0, 100.0);
        let card_y = 76.0;
        let card_h = 190.0 + extra * 0.4 - shrink * 0.5;
        let gap = 12.0 + extra * 0.05 - shrink * 0.05;
        let actions_y = card_y + card_h + gap;
        let account_y = actions_y + 38.0 + gap;
        let small_h = 88.0 + extra * 0.2 - shrink * 0.22;
        let deploy_y = account_y + small_h + gap;
        (
            14.0,
            48.0,
            16.0,
            128.0,
            card_y,
            card_h,
            card_y + 10.0,
            (card_h - 20.0) / 6.0,
            actions_y,
            38.0,
            account_y,
            small_h,
            deploy_y,
            34.0 + extra * 0.03,
            140.0,
            92.0,
            92.0,
        )
    } else {
        (
            24.0, 62.0, 26.0, 148.0, 96.0, 240.0, 108.0, 35.0, 352.0, 42.0, 420.0, 112.0, 548.0,
            38.0, 156.0, 104.0, 104.0,
        )
    };
    let title = Rt::new(
        x,
        title_y,
        content_w - pill_w - 24.0,
        if compact { 32.0 } else { 36.0 },
    );
    let subtitle = Rt::new(x, sub_y, content_w - pill_w - 24.0, 20.0);
    let pill = Rt::new(
        x + content_w - pill_w,
        pill_y,
        pill_w,
        if compact { 28.0 } else { 30.0 },
    );

    let card = Rt::new(x, card_y, content_w, card_h);
    let mut rows = [Rt::new(0.0, 0.0, 0.0, 0.0); 6];
    for (i, item) in rows.iter_mut().enumerate() {
        *item = Rt::new(x + 20.0, row_y + i as f32 * row_h, content_w - 40.0, row_h);
    }

    let btn_gap = 12.0;
    // 极端窄工作区（高缩放 + 小屏）下按比例收缩按钮，保证“详情/清理”仍可点击。
    let buttons_total = enable_w + check_w + details_w;
    let buttons_avail = (content_w - btn_gap * 2.0).max(0.0);
    let action_scale = if buttons_total > buttons_avail {
        buttons_avail / buttons_total
    } else {
        1.0
    };
    let (enable_w, check_w, details_w) = (
        enable_w * action_scale,
        check_w * action_scale,
        details_w * action_scale,
    );
    let enable = Rt::new(x, actions_y, enable_w, act_h);
    let check = Rt::new(x + enable_w + btn_gap, actions_y, check_w, act_h);
    let details = Rt::new(
        x + enable_w + check_w + btn_gap * 2.0,
        actions_y,
        details_w,
        act_h,
    );
    let account = Rt::new(x, account_y, content_w, small_h);
    let prepare_w = if compact { 140.0 } else { 148.0 };
    let cleanup_w = if compact { 108.0 } else { 116.0 };
    let small_total = prepare_w + cleanup_w;
    let small_avail = (content_w - 12.0).max(0.0);
    let small_scale = if small_total > small_avail {
        small_avail / small_total
    } else {
        1.0
    };
    let (prepare_w, cleanup_w) = (prepare_w * small_scale, cleanup_w * small_scale);
    let prepare = Rt::new(
        x + content_w - cleanup_w - prepare_w - 12.0,
        account_y + (small_h - small_btn_h) / 2.0,
        prepare_w,
        small_btn_h,
    );
    let cleanup = Rt::new(
        x + content_w - cleanup_w,
        account_y + (small_h - small_btn_h) / 2.0,
        cleanup_w,
        small_btn_h,
    );

    let deploy = Rt::new(x, deploy_y, content_w, small_h);
    let uninstall = Rt::new(
        x + content_w - cleanup_w,
        deploy_y + (small_h - small_btn_h) / 2.0,
        cleanup_w,
        small_btn_h,
    );

    let footer_y = h - if compact { 32.0 } else { 44.0 };
    let footer = Rt::new(x, footer_y, content_w, 24.0);
    let disclaimer = Rt::new(x + content_w - 176.0, footer_y, 80.0, 24.0);
    let log = Rt::new(x + content_w - 88.0, footer_y, 88.0, 24.0);

    MainLayout {
        compact,
        title,
        subtitle,
        pill,
        card,
        rows,
        enable,
        check,
        details,
        account,
        prepare,
        cleanup,
        deploy,
        uninstall,
        footer,
        log,
        disclaimer,
    }
}

impl MainLayout {
    /// 主内容可滚动的距离；footer 固定，不参与滚动。
    pub fn content_scroll_max(&self) -> f32 {
        (self.deploy.y + self.deploy.h - self.footer.y).max(0.0)
    }

    /// 上移主内容（dy 为正表示向下滚动），footer/日志/免责声明保持固定。
    pub fn shift_content(&mut self, dy: f32) {
        if dy == 0.0 {
            return;
        }
        for rt in [
            &mut self.title,
            &mut self.subtitle,
            &mut self.pill,
            &mut self.card,
            &mut self.enable,
            &mut self.check,
            &mut self.details,
            &mut self.account,
            &mut self.prepare,
            &mut self.cleanup,
            &mut self.deploy,
            &mut self.uninstall,
        ] {
            rt.y -= dy;
        }
        for row in &mut self.rows {
            row.y -= dy;
        }
    }
}

pub struct ModalLayout {
    pub card: Rt,
    pub title: Rt,
    pub body: Rt,
    pub primary: Rt,
    pub secondary: Rt,
    pub field_name: Rt,
    pub field_password: Rt,
    pub field_confirm: Rt,
    pub label_name: Rt,
    pub label_password: Rt,
    pub label_confirm: Rt,
    pub hint: Rt,
    /// 账户弹窗处于极矮工作区模式：提示只能用单行，字段间距已压缩。
    pub account_tiny: bool,
}

pub fn modal(kind: ModalKind, w: f32, h: f32) -> ModalLayout {
    let (base_w, base_h): (f32, f32) = match kind {
        ModalKind::Message => (470.0, 236.0),
        ModalKind::Confirm => (470.0, 258.0),
        ModalKind::Consent => (660.0, 540.0),
        ModalKind::Account => (540.0, 486.0),
        ModalKind::Details | ModalKind::Log => (700.0, 552.0),
    };
    // 宽度和高度都以当前客户区为硬边界：极端高缩放下也不能让卡片或按钮移出屏幕。
    let cw = base_w.min((w - 32.0).max(1.0));
    let ch = base_h.min((h - 8.0).max(0.0));
    let x = ((w - cw) / 2.0).max(0.0);
    let y = ((h - ch) / 2.0).max(0.0);
    let card = Rt::new(x, y, cw, ch);

    let title_h = 34.0_f32.min((ch - 8.0).max(0.0));
    let title = Rt::new(x + 28.0, y + 22.0, (cw - 56.0).max(0.0), title_h);
    let body_h = (ch - 152.0).max(0.0);
    let body = Rt::new(x + 28.0, y + 66.0, (cw - 56.0).max(0.0), body_h);

    // 窄窗口下按钮按可用宽度等比收缩，至少保留可点击宽度。
    let btn_w = ((cw - 56.0 - 12.0) / 2.0).clamp(80.0, 108.0);
    let btn_h = 38.0_f32.min((ch - 70.0).max(0.0));
    let primary = Rt::new(
        x + (cw - 28.0 - btn_w).max(0.0),
        y + (ch - 58.0).max(0.0),
        btn_w,
        btn_h,
    );
    let secondary = Rt::new(
        (primary.x - 12.0 - btn_w).max(x + 28.0),
        primary.y,
        btn_w,
        btn_h,
    );

    let label_x = x + 28.0;
    let field_w = (cw - 56.0).max(0.0);
    // 账户弹窗不可滚动：正常、紧凑、极矮三档排布，任何一档都不与按钮重叠。
    let compact_account = matches!(kind, ModalKind::Account) && ch < 430.0;
    let account_tiny = matches!(kind, ModalKind::Account) && ch < 360.0;
    let (
        label_name_y,
        field_name_y,
        label_password_y,
        field_password_y,
        label_confirm_y,
        field_confirm_y,
        hint_y,
        hint_h,
        field_h,
        label_h,
    ) = if account_tiny {
        // 按钮实际位于 ch-58；提示必须压在按钮上方。
        let btn_y = (ch - 58.0).max(0.0);
        let hint_y = (btn_y - 22.0).max(0.0);
        let top = 50.0;
        let bottom = (hint_y - 4.0).max(top);
        let row_h = ((bottom - top) / 3.0).max(0.0);
        // 行内标签与输入框按行高等比分配，极端矮窗口下宁可裁字也不重叠。
        let label_h = (row_h * 0.4).clamp(0.0, 13.0);
        let field_h = (row_h - label_h).clamp(0.0, 40.0);
        (
            top,
            top + label_h,
            top + row_h,
            top + row_h + label_h,
            top + row_h * 2.0,
            top + row_h * 2.0 + label_h,
            hint_y,
            16.0,
            field_h,
            label_h,
        )
    } else if compact_account {
        (
            58.0,
            78.0,
            114.0,
            134.0,
            170.0,
            190.0,
            226.0,
            (ch - 66.0 - 226.0).max(20.0),
            32.0,
            18.0,
        )
    } else {
        (
            70.0, 92.0, 148.0, 170.0, 226.0, 248.0, 300.0, 64.0, 42.0, 18.0,
        )
    };
    let label_name = Rt::new(label_x, y + label_name_y, field_w, label_h);
    let field_name = Rt::new(label_x, y + field_name_y, field_w, field_h);
    let label_password = Rt::new(label_x, y + label_password_y, field_w, label_h);
    let field_password = Rt::new(label_x, y + field_password_y, field_w, field_h);
    let label_confirm = Rt::new(label_x, y + label_confirm_y, field_w, label_h);
    let field_confirm = Rt::new(label_x, y + field_confirm_y, field_w, field_h);
    let hint = Rt::new(label_x, y + hint_y, field_w, hint_h);

    ModalLayout {
        card,
        title,
        body,
        primary,
        secondary,
        field_name,
        field_password,
        field_confirm,
        label_name,
        label_password,
        label_confirm,
        hint,
        account_tiny,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inside(outer: Rt, inner: Rt) -> bool {
        inner.x >= outer.x - 0.01
            && inner.y >= outer.y - 0.01
            && inner.x + inner.w <= outer.x + outer.w + 0.01
            && inner.y + inner.h <= outer.y + outer.h + 0.01
    }

    #[test]
    fn modals_never_leave_the_client() {
        for (w, h) in [
            (640.0, 620.0),
            (640.0, 310.0),
            (500.0, 250.0),
            (400.0, 220.0),
            (360.0, 180.0),
        ] {
            for kind in [
                ModalKind::Message,
                ModalKind::Confirm,
                ModalKind::Consent,
                ModalKind::Account,
                ModalKind::Details,
                ModalKind::Log,
            ] {
                let l = modal(kind, w, h);
                assert!(inside(Rt::new(0.0, 0.0, w, h), l.card), "{kind:?} {w}x{h}");
                assert!(inside(l.card, l.primary), "{kind:?} {w}x{h}");
                assert!(inside(l.card, l.secondary), "{kind:?} {w}x{h}");
            }
        }
    }

    #[test]
    fn tiny_account_fields_do_not_overlap_buttons() {
        for h in [310.0, 250.0, 220.0, 190.0, 180.0] {
            let l = modal(ModalKind::Account, 640.0, h);
            assert!(l.account_tiny || h >= 360.0);
            assert!(
                l.field_confirm.y + l.field_confirm.h <= l.primary.y,
                "h={h}"
            );
            assert!(l.hint.y + l.hint.h <= l.primary.y, "h={h}");
            assert!(l.label_confirm.y + l.label_confirm.h <= l.field_confirm.y + 0.01);
        }
    }

    #[test]
    fn narrow_main_controls_stay_inside_the_client() {
        for w in [320.0, 360.0, 400.0, 560.0] {
            let l = main(w, 440.0);
            for rt in [
                l.enable,
                l.check,
                l.details,
                l.account,
                l.prepare,
                l.cleanup,
                l.deploy,
                l.uninstall,
                l.footer,
                l.log,
                l.disclaimer,
            ] {
                assert!(inside(Rt::new(0.0, 0.0, w, 440.0), rt), "w={w}");
            }
        }
    }

    #[test]
    fn main_content_scrolls_only_when_needed() {
        assert_eq!(main(640.0, 620.0).content_scroll_max(), 0.0);
        assert_eq!(main(640.0, 440.0).content_scroll_max(), 0.0);
        assert!(main(640.0, 300.0).content_scroll_max() > 0.0);
    }
}
