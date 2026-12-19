use std::collections::HashSet;
use std::fmt::Write;
use std::net::Ipv6Addr;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

use cef::{
    Basetime, BinaryValue, CefString, ImplBinaryValue, ImplSelectClientCertificateCallback,
    ImplX509CertPrincipal, ImplX509Certificate, SelectClientCertificateCallback, X509CertPrincipal,
    X509Certificate,
};
use sha2::{Digest, Sha256};
use url::{Host, Url};

use crate::output::Output;
use crate::prompts::sanitize_wire_line;
use crate::wire::{ClientCertCandidate, ClientCertRequest, EngineMsg};

const MAX_HELD: usize = 8;
const MAX_CERTS: usize = 32;
const MAX_FIELD: usize = 256;
const MAX_BINARY_BYTES: usize = 1024 * 1024;

#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct Endpoint {
    host: Host<String>,
    port: u16,
}

impl Endpoint {
    pub(crate) fn new(host: &CefString, port: i32) -> Option<Self> {
        let port = u16::try_from(port).ok().filter(|&port| port != 0)?;
        let host = host.to_string();
        let host = match host.parse::<Ipv6Addr>() {
            Ok(ip) => Host::Ipv6(ip),
            Err(_) => Host::parse(&host).ok()?,
        };
        Some(Self { host, port })
    }

    pub(crate) fn matches(&self, url: &str) -> bool {
        let Some(origin) = browser_policy::destination_origin(url) else {
            return false;
        };
        Url::parse(&origin).is_ok_and(|url| {
            url.scheme() == "https"
                && url.port_or_known_default() == Some(self.port)
                && url.host().is_some_and(|host| host.to_owned() == self.host)
        })
    }

    fn origin(&self) -> String {
        if self.port == 443 {
            format!("https://{}", self.host)
        } else {
            format!("https://{}:{}", self.host, self.port)
        }
    }
}

struct HeldSelection {
    callback: SelectClientCertificateCallback,
    certs: Vec<(ClientCertCandidate, X509Certificate)>,
}

impl HeldSelection {
    fn new(callback: &SelectClientCertificateCallback, certs: &[Option<X509Certificate>]) -> Self {
        Self {
            callback: callback.clone(),
            certs: certs
                .iter()
                .flatten()
                .filter_map(candidate)
                .take(MAX_CERTS)
                .collect(),
        }
    }

    fn select(mut self, fingerprint: Option<&str>) {
        let cert = fingerprint.and_then(|fingerprint| {
            self.certs
                .iter_mut()
                .find(|(candidate, _)| candidate.fingerprint == fingerprint)
        });
        self.callback.select(cert.map(|(_, cert)| cert));
    }
}

struct Pending {
    endpoint: Endpoint,
    request: ClientCertRequest,
    selections: Vec<HeldSelection>,
}

impl Pending {
    fn select(self, fingerprint: Option<&str>) {
        for selection in self.selections {
            selection.select(fingerprint);
        }
    }
}

#[derive(Default)]
struct State {
    pending: Vec<Pending>,
    dismissed: HashSet<Endpoint>,
    agent_notified: HashSet<Endpoint>,
}

impl State {
    fn can_hold(&self, endpoint: &Endpoint) -> bool {
        !self.dismissed.contains(endpoint)
            && self
                .pending
                .iter()
                .map(|p| p.selections.len())
                .sum::<usize>()
                < MAX_HELD
    }

    fn take_pending(&mut self, clear_refusals: bool) -> (Vec<Pending>, bool) {
        let pending = std::mem::take(&mut self.pending);
        let reset = !pending.is_empty() || (clear_refusals && !self.dismissed.is_empty());
        self.agent_notified.clear();
        if clear_refusals {
            // This only resets our suppression. Chromium may still cache a declined certificate.
            self.dismissed = HashSet::new();
        }
        (pending, reset)
    }
}

#[derive(Default)]
pub(crate) struct TabClientCerts {
    state: Mutex<State>,
    supported: Arc<AtomicBool>,
}

impl TabClientCerts {
    pub(crate) fn new(supported: Arc<AtomicBool>) -> Self {
        Self {
            state: Mutex::default(),
            supported,
        }
    }

    pub(crate) fn is_pending(&self) -> bool {
        !self.state.lock().unwrap().pending.is_empty()
    }

    pub(crate) fn notify_agent_if_first_party(
        &self,
        (endpoint, third_party): (Endpoint, bool),
        tab_id: u64,
        out: &Output,
    ) {
        if third_party || !self.supported.load(Ordering::Relaxed) {
            return;
        }
        let first = {
            let mut state = self.state.lock().unwrap();
            state.agent_notified.len() < MAX_HELD && state.agent_notified.insert(endpoint.clone())
        };
        if first {
            let _ = out.send(EngineMsg::AuthAgentRequired {
                tab_id,
                origin: endpoint.origin(),
            });
        }
    }

    pub(crate) fn hold(
        &self,
        target: (Endpoint, bool),
        callback: &SelectClientCertificateCallback,
        certs: &[Option<X509Certificate>],
        tab_id: u64,
        next_id: impl FnOnce() -> u64,
        out: &Output,
    ) {
        let can_hold = self.state.lock().unwrap().can_hold(&target.0);
        if !can_hold {
            callback.select(None);
            return;
        }
        let selection = HeldSelection::new(callback, certs);
        if selection.certs.is_empty() {
            selection.select(None);
        } else {
            match self.enqueue(target, selection, next_id) {
                Enqueue::New(request) => self.send_request(tab_id, request, out),
                Enqueue::Coalesced => {}
                Enqueue::Rejected(selection) => selection.select(None),
            }
        }
    }

    fn send_request(&self, tab_id: u64, request: ClientCertRequest, out: &Output) {
        let id = request.id;
        if out
            .send(EngineMsg::ClientCertRequest { tab_id, request })
            .is_err()
        {
            self.answer(id, None, false);
        }
    }

    fn enqueue(
        &self,
        (endpoint, third_party): (Endpoint, bool),
        selection: HeldSelection,
        next_id: impl FnOnce() -> u64,
    ) -> Enqueue {
        let mut state = self.state.lock().unwrap();
        if !state.can_hold(&endpoint) {
            return Enqueue::Rejected(selection);
        }
        // A second handshake can offer a different list. It shares the answer, not the CEF handles.
        // A one-time top-level choice must never settle a third-party handshake.
        if let Some(p) = state
            .pending
            .iter_mut()
            .find(|p| p.endpoint == endpoint && p.request.third_party == third_party)
        {
            p.selections.push(selection);
            return Enqueue::Coalesced;
        }
        let request = ClientCertRequest {
            id: next_id(),
            host: endpoint.host.to_string(),
            port: endpoint.port,
            is_proxy: false,
            third_party,
            certs: selection
                .certs
                .iter()
                .map(|(cert, _)| cert.clone())
                .collect(),
        };
        state.pending.push(Pending {
            endpoint,
            request: request.clone(),
            selections: vec![selection],
        });
        Enqueue::New(request)
    }

    pub(crate) fn answer(&self, id: u64, fingerprint: Option<&str>, user_cancelled: bool) {
        let completion = {
            let mut state = self.state.lock().unwrap();
            let Some(pos) = state.pending.iter().position(|p| p.request.id == id) else {
                return;
            };
            let pending = state.pending.remove(pos);
            let fingerprint =
                fingerprint.filter(|&fp| pending.request.certs.iter().any(|c| c.fingerprint == fp));
            if user_cancelled && !pending.request.third_party {
                state.dismissed.insert(pending.endpoint.clone());
            }
            (pending, fingerprint)
        };
        completion.0.select(completion.1);
    }

    pub(crate) fn dismiss(&self, clear_refusals: bool, tab_id: u64, out: Option<&Output>) {
        let (pending, reset) = self.state.lock().unwrap().take_pending(clear_refusals);
        self.send_reset(reset, tab_id, out);
        for request in pending {
            request.select(None);
        }
    }

    pub(crate) fn exclude_agent(&self, tab_id: u64, out: &Output) {
        let (pending, reset) = self.state.lock().unwrap().take_pending(false);
        self.send_reset(reset, tab_id, Some(out));
        for request in pending {
            let target = (request.endpoint.clone(), request.request.third_party);
            request.select(None);
            self.notify_agent_if_first_party(target, tab_id, out);
        }
    }

    fn send_reset(&self, reset: bool, tab_id: u64, out: Option<&Output>) {
        if reset
            && self.supported.load(Ordering::Relaxed)
            && let Some(out) = out
        {
            let _ = out.send(EngineMsg::ClientCertReset { tab_id });
        }
    }

    pub(crate) fn replay(&self, tab_id: u64, out: &Output) {
        let requests: Vec<_> = self
            .state
            .lock()
            .unwrap()
            .pending
            .iter()
            .map(|p| p.request.clone())
            .collect();
        for request in requests {
            self.send_request(tab_id, request, out);
        }
    }
}

enum Enqueue {
    New(ClientCertRequest),
    Coalesced,
    Rejected(HeldSelection),
}

fn candidate(cert: &X509Certificate) -> Option<(ClientCertCandidate, X509Certificate)> {
    let der = binary_bytes(cert.derencoded()?)?;
    let fingerprint = format!("{:x}", Sha256::digest(der));
    let serial = cert
        .serial_number()
        .and_then(binary_bytes)
        .map_or_else(String::new, |bytes| hex(&bytes));
    Some((
        ClientCertCandidate {
            fingerprint,
            subject: principal_name(cert.subject()),
            issuer: principal_name(cert.issuer()),
            serial: sanitize_wire_line(&serial, MAX_FIELD),
            not_before: unix_millis(cert.valid_start()),
            not_after: unix_millis(cert.valid_expiry()),
        },
        cert.clone(),
    ))
}

fn binary_bytes(value: BinaryValue) -> Option<Vec<u8>> {
    let size = value.size();
    if size == 0 || size > MAX_BINARY_BYTES {
        return None;
    }
    let mut bytes = vec![0; size];
    (value.data(Some(&mut bytes), 0) == size).then_some(bytes)
}

fn hex(bytes: &[u8]) -> String {
    let mut text = String::new();
    for byte in bytes.iter().take(MAX_FIELD / 2) {
        let _ = write!(&mut text, "{byte:02x}");
    }
    text
}

fn principal_name(principal: Option<X509CertPrincipal>) -> String {
    let Some(principal) = principal else {
        return String::new();
    };
    let display = CefString::from(&principal.display_name()).to_string();
    let name = sanitize_wire_line(&display, MAX_FIELD);
    if name.is_empty() {
        sanitize_wire_line(
            &CefString::from(&principal.common_name()).to_string(),
            MAX_FIELD,
        )
    } else {
        name
    }
}

fn unix_millis(time: Basetime) -> Option<i64> {
    const UNIX_EPOCH_MICROS: i64 = 11_644_473_600_000_000;
    if time.val == 0 {
        return None;
    }
    Some(time.val.checked_sub(UNIX_EPOCH_MICROS)?.div_euclid(1_000))
}
