//! 所有版式在这里计算一次，渲染与命中测试共用，保证像素契约一致。

use super::theme::Rt;
use super::ModalKind;

const MARGIN: f32 = 32.0;
const CONTENT_MAX: f32 = 980.0;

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
    let compact = h < 700.0;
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
        let extra = (h - 560.0).clamp(0.0, 140.0);
        let card_y = 76.0;
        let card_h = 190.0 + extra * 0.4;
        let gap = 12.0 + extra * 0.05;
        let actions_y = card_y + card_h + gap;
        let account_y = actions_y + 38.0 + gap;
        let small_h = 88.0 + extra * 0.2;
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
}

pub fn modal(kind: ModalKind, w: f32, h: f32) -> ModalLayout {
    let (cw, ch) = match kind {
        ModalKind::Message => (470.0, 236.0),
        ModalKind::Confirm => (470.0, 258.0),
        ModalKind::Consent => (660.0, 540.0),
        ModalKind::Account => (540.0, 486.0),
        ModalKind::Details | ModalKind::Log => (700.0, 552.0),
    };
    let x = (w - cw) / 2.0;
    let y = (h - ch) / 2.0;
    let card = Rt::new(x, y, cw, ch);

    let title = Rt::new(x + 28.0, y + 22.0, cw - 56.0, 34.0);
    let body = Rt::new(x + 28.0, y + 66.0, cw - 56.0, ch - 152.0);

    let btn_w = 108.0;
    let btn_h = 38.0;
    let primary = Rt::new(x + cw - 28.0 - btn_w, y + ch - 58.0, btn_w, btn_h);
    let secondary = Rt::new(primary.x - 12.0 - btn_w, primary.y, btn_w, btn_h);

    let label_x = x + 28.0;
    let field_w = cw - 56.0;
    let label_name = Rt::new(label_x, y + 70.0, field_w, 18.0);
    let field_name = Rt::new(label_x, y + 92.0, field_w, 42.0);
    let label_password = Rt::new(label_x, y + 148.0, field_w, 18.0);
    let field_password = Rt::new(label_x, y + 170.0, field_w, 42.0);
    let label_confirm = Rt::new(label_x, y + 226.0, field_w, 18.0);
    let field_confirm = Rt::new(label_x, y + 248.0, field_w, 42.0);
    let hint = Rt::new(label_x, y + 300.0, field_w, 64.0);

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
    }
}
