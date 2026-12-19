//! Keyboard ownership and modal focus-trap rules for in-pane browser JS dialogs and HTTP auth
//! challenges (`packages/gui-plugins/src/browser/prompt-keys.ts` & `prompts.tsx`).

use std::sync::LazyLock;

use browser_pane::prompts::{ClientCertAnswer, DialogGate, QueuedClientCert, RememberClientCert};
use browser_pane::DialogKind;
use rune::{Key, KeyEvent, Keybind, Tx};

use super::super::host::BrowserSurfaceHost;
use super::{
    AUTH_CANCEL_KEY, AUTH_PASS_KEY, AUTH_SUBMIT_KEY, AUTH_USER_KEY, CERT_CANCEL_KEY, CERT_OPTION_KEY,
    CERT_REMEMBER_KEY, CERT_USE_KEY, PROMPT_CANCEL_KEY, client_cert_option_key,
    PROMPT_INPUT_KEY, PROMPT_OK_KEY, PROMPT_STOP_KEY, clear_auth_for_tab, is_modal_key,
    pane_modal_key,
};

static ESCAPE_HATCH_KEYS: LazyLock<Keybind> =
    LazyLock::new(|| Keybind::new("f6, shift+f6, mod+l"));

fn is_escape_hatch(ev: &KeyEvent) -> bool {
    // F6, Shift+F6, and Mod+L leave the prompt for the address bar without cancelling (`prompt-keys.ts:63-65`).
    ESCAPE_HATCH_KEYS.matches(ev)
}

/// System/window chords that always pass through a tab-modal prompt (`prompt-keys.ts:104-120`)
/// so a page can never trap the user from quitting or closing the window.
fn is_window_chord(ev: &KeyEvent) -> bool {
    let m = ev.mods;
    if cfg!(target_os = "macos") {
        if m.cmd && m.ctrl && !m.alt && matches!(&ev.key, Key::Command(c) if c.eq_ignore_ascii_case(&'f')) {
            return true;
        }
        if !m.cmd || m.ctrl {
            return false;
        }
        let ch = match &ev.key {
            Key::Command(c) => Some(c.to_ascii_lowercase()),
            Key::Text(s) if s == "`" => Some('`'),
            _ => None,
        };
        if !m.shift && !m.alt {
            return matches!(ch, Some('q' | 'h' | 'm' | '`'));
        }
        if m.alt && !m.shift {
            return ch == Some('h');
        }
        return m.shift && !m.alt && matches!(ch, Some('w' | 'n' | '`'));
    }
    if m.alt && !m.ctrl && !m.cmd && !m.shift && ev.key == Key::Function(4) {
        return true;
    }
    m.ctrl
        && m.shift
        && !m.alt
        && !m.cmd
        && matches!(&ev.key, Key::Command(c) if matches!(c.to_ascii_lowercase(), 'w' | 'n'))
}

fn modal_key_base<'a>(key: Option<&'a str>, tab_id: u64) -> Option<&'a str> {
    let (head, tail) = key?.rsplit_once('-')?;
    (tail.parse::<u64>().ok() == Some(tab_id)).then_some(head)
}

fn is_text_field_focused(focused: Option<&str>) -> bool {
    matches!(focused, Some(PROMPT_INPUT_KEY | AUTH_USER_KEY | AUTH_PASS_KEY))
}

fn toggle_stop_dialogs(s: &mut dyn BrowserSurfaceHost, tab_id: u64, dialog_id: u64) {
    if s.prompts_untracked()
        .dialogs
        .get(&tab_id)
        .is_some_and(|f| f.id == dialog_id)
        && let Some(form) = s.prompts_mut().dialogs.get_mut(&tab_id)
    {
        form.stop = !form.stop;
    }
}

/// Keys that belong to a focused Rune `TextInput` inside the modal (`prompt-keys.ts:72-91`).
fn field_owns_key(ev: &KeyEvent) -> bool {
    let m = ev.mods;
    if matches!(ev.key, Key::Modifier { .. }) {
        return true;
    }
    // AltGr on Windows/Linux (`Ctrl+Alt` + text) types layout characters (`@`, `{`, `€`).
    if !cfg!(target_os = "macos") && m.ctrl && m.alt && !m.cmd && matches!(ev.key, Key::Text(_)) {
        return true;
    }
    let plain = !m.ctrl && !m.cmd && !m.alt;
    if plain {
        return !matches!(ev.key, Key::Function(_) | Key::Enter | Key::Escape | Key::Tab);
    }
    if cfg!(target_os = "macos") {
        if m.alt && !m.cmd && !m.ctrl {
            return true;
        }
        if m.ctrl && !m.cmd && !m.alt {
            return !matches!(ev.key, Key::Tab) && !matches!(&ev.key, Key::Text(s) if s == "`");
        }
    }
    let cmd = if cfg!(target_os = "macos") { m.cmd && !m.ctrl } else { m.ctrl && !m.logo };
    if cmd && !m.alt {
        if matches!(
            ev.key,
            Key::Left | Key::Right | Key::Up | Key::Down | Key::Home | Key::End | Key::Backspace | Key::Delete
        ) {
            return true;
        }
        if let Key::Command(c) = ev.key {
            let ch = c.to_ascii_lowercase();
            if m.shift {
                return matches!(ch, 'z' | 'v');
            }
            return matches!(ch, 'a' | 'c' | 'x' | 'v' | 'z') || (!cfg!(target_os = "macos") && ch == 'y');
        }
        if !cfg!(target_os = "macos") && !m.shift && ev.key == Key::Insert {
            return true;
        }
    }
    false
}

fn cycle_focus(order: &[&'static str], tx: &mut Tx, tab_id: u64, reverse: bool) {
    if order.is_empty() {
        return;
    }
    let cur = modal_key_base(tx.focused(), tab_id).and_then(|f| order.iter().position(|&k| k == f));
    let next = match (cur, reverse) {
        (Some(i), false) => (i + 1) % order.len(),
        (Some(0), true) => order.len() - 1,
        (Some(i), true) => i - 1,
        (None, false) => 0,
        (None, true) => order.len() - 1,
    };
    tx.focus(pane_modal_key(order[next], tab_id), true);
}

/// Handles a key event while focus is inside the JS dialog or HTTP auth card (runs on the card's
/// `.on_key(...)` before Rune's `focus_key`, `TextEdit`, and window `on_key`, and also as the
/// `MODAL`-band fallback while the browser pane holds focus).
pub(super) fn handle_modal_key(s: &mut dyn BrowserSurfaceHost, tab_id: u64, ev: &KeyEvent, tx: &mut Tx, from_card: bool) -> bool {
    if is_window_chord(ev) || is_escape_hatch(ev) {
        return false;
    }
    let plain = !ev.mods.ctrl && !ev.mods.alt && !ev.mods.cmd;
    let repeat = tx.key_repeat();
    let focused = modal_key_base(tx.focused(), tab_id);
    let text_focused = is_text_field_focused(focused);

    let dialog_info = s.browser().host.tab(tab_id).and_then(|t| match &t.prompts.dialog {
        DialogGate::Open { dialog, repeat: is_repeat, input, .. } => {
            Some((dialog.id, dialog.kind, *is_repeat, input.is_live()))
        }
        DialogGate::Idle { .. } => None,
    });
    if let Some((dialog_id, kind, is_repeat, armed)) = dialog_info {
        if plain && ev.key == Key::Escape {
            if !repeat {
                let stop = s.prompts()
                    .dialogs
                    .get(&tab_id)
                    .filter(|f| f.id == dialog_id)
                    .is_some_and(|f| f.stop);
                s.browser_mut().host.answer_dialog(tab_id, dialog_id, false, String::new(), stop);
            }
            return true;
        }
        if plain && ev.key == Key::Tab {
            let mut order: Vec<&'static str> = Vec::with_capacity(4);
            if kind == DialogKind::Prompt {
                order.push(PROMPT_INPUT_KEY);
            }
            if is_repeat && kind != DialogKind::Leave {
                order.push(PROMPT_STOP_KEY);
            }
            if kind != DialogKind::Alert {
                order.push(PROMPT_CANCEL_KEY);
            }
            order.push(PROMPT_OK_KEY);
            cycle_focus(&order, tx, tab_id, ev.mods.shift);
            return true;
        }
        if plain && !ev.mods.shift && ev.key == Key::Enter {
            if repeat {
                return true;
            }
            if focused == Some(PROMPT_STOP_KEY) {
                toggle_stop_dialogs(s, tab_id, dialog_id);
                return true;
            }
            if !armed {
                return true;
            }
            let accept = focused != Some(PROMPT_CANCEL_KEY);
            let (val, stop) = match s.prompts()
                .dialogs
                .get(&tab_id)
                .filter(|f| f.id == dialog_id)
            {
                Some(form) => (
                    if accept && kind == DialogKind::Prompt { form.input.text.clone() } else { String::new() },
                    form.stop,
                ),
                None => (String::new(), false),
            };
            s.browser_mut().host.answer_dialog(tab_id, dialog_id, accept, val, stop);
            return true;
        }
        if plain && matches!(&ev.key, Key::Text(t) if t == " ") && !text_focused {
            if !repeat && focused == Some(PROMPT_STOP_KEY) {
                toggle_stop_dialogs(s, tab_id, dialog_id);
                return true;
            }
            if repeat || !armed {
                return true;
            }
            return false;
        }
        if from_card && text_focused && field_owns_key(ev) {
            return false;
        }
        return true;
    }

    let auth_info = s.browser().host.tab(tab_id)
        .and_then(|t| t.prompts.auth.active().map(|a| (a.challenge.id, a.input.is_live())));
    if let Some((auth_id, armed)) = auth_info {
        if plain && ev.key == Key::Escape {
            if !repeat {
                clear_auth_for_tab(s, tab_id);
                s.browser_mut().host.answer_auth(tab_id, auth_id, None);
            }
            return true;
        }
        if plain && ev.key == Key::Tab {
            let order = [AUTH_USER_KEY, AUTH_PASS_KEY, AUTH_CANCEL_KEY, AUTH_SUBMIT_KEY];
            cycle_focus(&order, tx, tab_id, ev.mods.shift);
            return true;
        }
        if plain && !ev.mods.shift && ev.key == Key::Enter {
            if repeat {
                return true;
            }
            if focused == Some(AUTH_USER_KEY)
                && s.prompts()
                    .auths
                    .get(&tab_id)
                    .filter(|f| f.id == auth_id)
                    .is_none_or(|f| f.pass.text.is_empty())
            {
                tx.focus(pane_modal_key(AUTH_PASS_KEY, tab_id), true);
                return true;
            }
            if !armed {
                return true;
            }
            if focused == Some(AUTH_CANCEL_KEY) {
                clear_auth_for_tab(s, tab_id);
                s.browser_mut().host.answer_auth(tab_id, auth_id, None);
            } else if let Some(creds) = s.prompts()
                .auths
                .get(&tab_id)
                .filter(|f| f.id == auth_id)
                .map(|f| (f.user.text.clone(), f.pass.text.clone()))
            {
                clear_auth_for_tab(s, tab_id);
                s.browser_mut().host.answer_auth(tab_id, auth_id, Some(creds));
            }
            return true;
        }
        if plain && matches!(&ev.key, Key::Text(t) if t == " ") && !text_focused && (repeat || !armed) {
            return true;
        }
        if from_card && text_focused && field_owns_key(ev) {
            return false;
        }
        return true;
    }
    let cert = s.browser().host.tab(tab_id).and_then(|t| t.prompts.client_cert());
    let Some(cert) = cert else { return false };
    let id = cert.request.id;
    match client_cert_key(cert, tab_id, ev, tx, plain) {
        ClientCertKey::Consume => {}
        ClientCertKey::Select(index) => s.browser_mut().host.select_client_cert(tab_id, id, index),
        ClientCertKey::Remember => s.browser_mut().host.toggle_remember_client_cert(tab_id, id),
        ClientCertKey::Answer(answer) => s.browser_mut().host.answer_client_cert(tab_id, id, answer),
    }
    true
}

enum ClientCertKey {
    Consume,
    Select(usize),
    Remember,
    Answer(ClientCertAnswer),
}

fn client_cert_key(cert: &QueuedClientCert, tab_id: u64, ev: &KeyEvent, tx: &mut Tx, plain: bool) -> ClientCertKey {
    if !plain { return ClientCertKey::Consume; }
    if ev.key == Key::Tab {
        cycle_client_cert_focus(cert, tab_id, tx, ev.mods.shift);
        return ClientCertKey::Consume;
    }
    if tx.key_repeat() { return ClientCertKey::Consume; }
    if ev.key == Key::Escape { return ClientCertKey::Answer(ClientCertAnswer::Cancel); }
    if !cert.armed() { return ClientCertKey::Consume; }
    let focused = modal_key_base(tx.focused(), tab_id);
    let index = focused.and_then(|key| key.strip_prefix(CERT_OPTION_KEY))
        .and_then(|index| index.parse::<usize>().ok());
    let count = cert.request.certs.len();
    if count > 0 && matches!(ev.key, Key::Up | Key::Down) && let Some(index) = index {
        let index = (index + if ev.key == Key::Down { 1 } else { count - 1 }) % count;
        focus_client_cert_option(tab_id, index, tx);
        return ClientCertKey::Select(index);
    }
    if (ev.key == Key::Enter && !ev.mods.shift) || matches!(&ev.key, Key::Text(s) if s == " ") {
        return match (focused, index) {
            (_, Some(index)) => ClientCertKey::Select(index),
            (Some(CERT_REMEMBER_KEY), _) => ClientCertKey::Remember,
            (Some(CERT_CANCEL_KEY), _) => ClientCertKey::Answer(ClientCertAnswer::Cancel),
            (Some(CERT_USE_KEY), _) => ClientCertKey::Answer(ClientCertAnswer::Use { saved_at: opencode_platform::wall_ms() }),
            _ => ClientCertKey::Consume,
        };
    }
    ClientCertKey::Consume
}

fn cycle_client_cert_focus(cert: &QueuedClientCert, tab_id: u64, tx: &mut Tx, reverse: bool) {
    let mut order = vec![CERT_OPTION_KEY];
    if cert.remember != RememberClientCert::Unavailable { order.push(CERT_REMEMBER_KEY); }
    order.push(CERT_CANCEL_KEY);
    if cert.selected.is_some() && cert.armed() { order.push(CERT_USE_KEY); }
    let focused = modal_key_base(tx.focused(), tab_id).map(|key| {
        if key.starts_with(CERT_OPTION_KEY) { CERT_OPTION_KEY } else { key }
    });
    let next = match (order.iter().position(|&key| Some(key) == focused), reverse) {
        (Some(index), true) => (index + order.len() - 1) % order.len(),
        (Some(index), false) => (index + 1) % order.len(),
        (None, true) => order.len() - 1,
        (None, false) => 0,
    };
    if order[next] == CERT_OPTION_KEY {
        focus_client_cert_option(tab_id, cert.selected.unwrap_or(0), tx);
    } else {
        tx.focus(pane_modal_key(order[next], tab_id), true);
    }
}

fn focus_client_cert_option(tab_id: u64, index: usize, tx: &mut Tx) {
    let key = client_cert_option_key(tab_id, index);
    tx.scroll_into_view(key.clone());
    tx.focus(key, true);
}

/// `MODAL`-band key isolation fallback when the browser pane holds focus behind an open modal.
pub fn modal_key(s: &mut dyn BrowserSurfaceHost, ev: &KeyEvent, tx: &mut Tx) -> bool {
    let Some(tab_id) = super::active_open_browser_tab_id(s) else { return false };
    if !s.browser().host.tab(tab_id)
        .is_some_and(|t| t.prompts.has_blocking_modal())
    {
        return false;
    }
    let inside = is_modal_key(tx.focused())
        || tx.focused() == Some("browser-surface")
        || s.has_focused_browser_pane(false);
    if !inside {
        return false;
    }
    handle_modal_key(s, tab_id, ev, tx, false)
}
