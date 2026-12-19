use browser_pane::prompts::{
    ClientCertAnswer, PermissionScope, QueuedClientCert, RememberClientCert,
};
use opencode_i18n::{date, t};
use opencode_ui::focus::FocusExt;
use opencode_ui::palette::{Pal, kit};
use opencode_ui::style::{UI_MED, UI_SMALL};
use opencode_ui::widgets::{BODY, button};
use rune::{Direction, El, Tx, col, el, icon, row, text};
use rune_kit::ButtonVariant;
use rune_theme_opencode::icons as ic;

use super::super::{
    CERT_CANCEL_KEY, CERT_CARD_KEY, CERT_REMEMBER_KEY, CERT_USE_KEY, client_cert_option_key,
    pane_modal_key,
};
use super::{BrowserSurfaceHost, activate_prompt_tab, modal_frame, waiting_badge};

pub(super) fn view<H: BrowserSurfaceHost + 'static>(
    p: &Pal,
    tab_id: u64,
    cert: &QueuedClientCert,
    scope: &PermissionScope,
    waiting: usize,
) -> El {
    let title = t!("rune.browser.prompt.clientCert.title");
    let host = format!("\u{2066}{}\u{2069}", cert.host);
    let list = col()
        .w_full()
        .gap(4.0)
        .role("radiogroup")
        .label_static(title)
        .children(
            cert.request
                .certs
                .iter()
                .enumerate()
                .map(|(index, _)| option::<H>(p, tab_id, cert, index)),
        );
    let body = col()
        .w_full()
        .gap(8.0)
        .child(text(title).font(UI_MED).color(p.text).wrap())
        .child(
            text(t!("rune.browser.prompt.clientCert.site", host = host))
                .font(BODY)
                .color(p.text)
                .wrap_anywhere(),
        )
        .child(
            opencode_ui::scroller::scroller(pane_modal_key("browser-cert-list", tab_id))
                .build::<H>(p, col().w_full().max_h(180.0), list),
        )
        .children(
            (cert.remember != RememberClientCert::Unavailable)
                .then(|| remember_toggle::<H>(p, tab_id, cert, scope)),
        )
        .child(
            text(t!("rune.browser.prompt.clientCert.help"))
                .font(UI_SMALL)
                .color(p.muted)
                .wrap(),
        )
        .child(footer::<H>(p, tab_id, cert, waiting));
    modal_frame::<H>(
        p,
        tab_id,
        CERT_CARD_KEY,
        CERT_CANCEL_KEY,
        title.to_owned(),
        body,
    )
}

fn option<H: BrowserSurfaceHost + 'static>(
    p: &Pal,
    tab_id: u64,
    cert: &QueuedClientCert,
    index: usize,
) -> El {
    let id = cert.request.id;
    let candidate = &cert.request.certs[index];
    let selected = cert.selected == Some(index);
    let unknown = t!("rune.browser.prompt.clientCert.unknown");
    let subject = if candidate.subject.is_empty() {
        unknown
    } else {
        &candidate.subject
    };
    let issuer = if candidate.issuer.is_empty() {
        unknown
    } else {
        &candidate.issuer
    };
    let subject = format!("\u{2068}{subject}\u{2069}");
    let issuer = format!("\u{2068}{issuer}\u{2069}");
    let issuer = t!("rune.browser.prompt.clientCert.issuer", issuer = issuer);
    let expires = candidate.not_after.map_or_else(
        || unknown.to_owned(),
        |at| {
            date::format(
                date::Style::DateTime,
                opencode_ui::style::moment(rune::LocalTime::at(at)),
            )
        },
    );
    let expires = t!("rune.browser.prompt.clientCert.expires", date = expires);
    let label = format!("{subject}, {issuer}, {expires}");
    row()
        .key(client_cert_option_key(tab_id, index))
        .role("radio")
        .checked(selected)
        .label(label)
        .w_full()
        .center_y()
        .gap(8.0)
        .padding(6.0)
        .radius(4.0)
        .fill(if selected { p.hover } else { p.layer1 })
        .focusable(true)
        .focus_default(p)
        .on_press(move |app: &mut H, tx: &mut Tx| {
            activate_prompt_tab(app, tab_id, tx);
            app.browser_mut().host.select_client_cert(tab_id, id, index);
        })
        .child(
            el().w(14.0)
                .h(14.0)
                .radius(7.0)
                .border(1.0, p.border)
                .center()
                .children(selected.then(|| el().w(6.0).h(6.0).radius(3.0).fill(p.text))),
        )
        .child(
            col()
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(subject)
                        .font(BODY)
                        .color(p.text)
                        .dir(Direction::Auto)
                        .truncate(),
                )
                .child(text(issuer).font(UI_SMALL).color(p.muted).truncate())
                .child(text(expires).font(UI_SMALL).color(p.muted).truncate()),
        )
}

fn remember_toggle<H: BrowserSurfaceHost + 'static>(
    p: &Pal,
    tab_id: u64,
    cert: &QueuedClientCert,
    scope: &PermissionScope,
) -> El {
    let checked = cert.remember == RememberClientCert::Remember;
    let id = cert.request.id;
    let label = if matches!(scope, PermissionScope::Session(_)) {
        t!("rune.browser.prompt.clientCert.rememberSession")
    } else {
        t!("rune.browser.prompt.clientCert.remember")
    };
    row()
        .key(pane_modal_key(CERT_REMEMBER_KEY, tab_id))
        .role("checkbox")
        .checked(checked)
        .label_static(label)
        .focusable(true)
        .focus_default(p)
        .radius(4.0)
        .gap(8.0)
        .center_y()
        .on_press(move |app: &mut H, tx: &mut Tx| {
            activate_prompt_tab(app, tab_id, tx);
            app.browser_mut()
                .host
                .toggle_remember_client_cert(tab_id, id);
        })
        .child(
            el().w(14.0)
                .h(14.0)
                .radius(3.0)
                .border(1.0, if checked { p.q.submit } else { p.border })
                .fill(if checked { p.q.submit } else { p.bg_base })
                .center()
                .children(checked.then(|| icon(&ic::CHECK_SMALL, 12.0).color(p.q.submit_text))),
        )
        .child(
            text(label)
                .font(UI_SMALL)
                .color(p.muted)
                .wrap()
                .grow(1.0)
                .shrink()
                .min_w(0.0),
        )
}

fn footer<H: BrowserSurfaceHost + 'static>(
    p: &Pal,
    tab_id: u64,
    cert: &QueuedClientCert,
    waiting: usize,
) -> El {
    let id = cert.request.id;
    let k = &kit(p);
    row()
        .w_full()
        .gap(8.0)
        .center_y()
        .child(
            row()
                .gap(8.0)
                .center_y()
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .children(waiting_badge(p, waiting)),
        )
        .child(
            button(t!("rune.browser.prompt.cancel"), ButtonVariant::Ghost)
                .on_press(move |app: &mut H| {
                    if app
                        .browser()
                        .host
                        .tab(tab_id)
                        .and_then(|tab| tab.prompts.client_cert())
                        .is_some_and(QueuedClientCert::armed)
                    {
                        app.browser_mut().host.answer_client_cert(
                            tab_id,
                            id,
                            ClientCertAnswer::Cancel,
                        );
                    }
                })
                .build(k)
                .key(pane_modal_key(CERT_CANCEL_KEY, tab_id)),
        )
        .child(
            button(
                t!("rune.browser.prompt.clientCert.continue"),
                ButtonVariant::Contrast,
            )
            .disabled(!cert.armed() || cert.selected.is_none())
            .on_press(move |app: &mut H| {
                app.browser_mut().host.answer_client_cert(
                    tab_id,
                    id,
                    ClientCertAnswer::Use {
                        saved_at: opencode_platform::wall_ms(),
                    },
                )
            })
            .build(k)
            .key(pane_modal_key(CERT_USE_KEY, tab_id)),
        )
}
