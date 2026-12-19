use std::collections::{HashMap, HashSet, VecDeque};
use std::mem::size_of;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use rune::time::Instant;
use serde::{Deserialize, Serialize};

use super::{
    InputGuard, PermissionScope, PromptQueueGate, QueuedPrompt, TabPromptState,
    sanitize_single_line_prompt,
};
use crate::BrowserHost;
use crate::protocol::{ClientCertCandidate, ClientCertRequest, HostMsg};

const MAX_PENDING: usize = 8;
const MAX_SAVED: usize = 256;
const MAX_FIELD: usize = 256;
// A 253-byte DNS name can also carry a root dot and a five-digit port.
const MAX_ENDPOINT: usize = 253 + 1 + 1 + 5;
const AUTO_LIMIT: usize = 3;
const AUTO_WINDOW: Duration = Duration::from_secs(60);

pub trait ClientCertStore: Send + Sync {
    fn read(&self) -> Option<String>;
    fn write(&self, json: String);
}

#[derive(Serialize, Deserialize)]
struct SavedChoice {
    host: String,
    fingerprint: String,
    subject: String,
    issuer: String,
    not_after: Option<i64>,
    saved_at: i64,
}

impl SavedChoice {
    fn heap_bytes(&self) -> usize {
        self.host.capacity()
            + self.fingerprint.capacity()
            + self.subject.capacity()
            + self.issuer.capacity()
    }
}

pub(crate) struct ClientCertChoices {
    store: Option<Box<dyn ClientCertStore>>,
    session: VecDeque<(String, SavedChoice)>,
    attempts: HashMap<String, VecDeque<Instant>>,
}

impl ClientCertChoices {
    fn new(store: Option<Box<dyn ClientCertStore>>) -> Self {
        Self {
            store,
            session: VecDeque::new(),
            attempts: HashMap::new(),
        }
    }

    pub(crate) fn estimated_bytes(&self) -> usize {
        size_of::<Self>()
            + self.session.capacity() * size_of::<(String, SavedChoice)>()
            + self
                .session
                .iter()
                .map(|(server, choice)| server.capacity() + choice.heap_bytes())
                .sum::<usize>()
            + self.attempts.capacity() * size_of::<(String, VecDeque<Instant>)>()
            + self
                .attempts
                .iter()
                .map(|(host, times)| host.capacity() + times.capacity() * size_of::<Instant>())
                .sum::<usize>()
    }

    fn can_remember(&self, scope: &PermissionScope) -> bool {
        match scope {
            PermissionScope::Profile => self.store.is_some(),
            PermissionScope::Session(_) => true,
            PermissionScope::VisitOnly => false,
        }
    }

    fn fingerprint(&self, scope: &PermissionScope, host: &str) -> Option<String> {
        match scope {
            PermissionScope::Profile => read_profile(self.store.as_deref()?)
                .into_iter()
                .rfind(|choice| choice.host == host)
                .map(|choice| choice.fingerprint),
            PermissionScope::Session(server) => {
                self.session.iter().rev().find_map(|(id, choice)| {
                    (id == server && choice.host == host).then(|| choice.fingerprint.clone())
                })
            }
            PermissionScope::VisitOnly => None,
        }
    }

    fn save(&mut self, scope: PermissionScope, choice: SavedChoice) {
        match scope {
            PermissionScope::Profile => {
                let Some(store) = &self.store else { return };
                // Other windows share the profile; merge into its current contents.
                let mut profile = read_profile(store.as_ref());
                profile.retain(|old| old.host != choice.host);
                push_bounded(&mut profile, choice);
                if let Ok(json) = serde_json::to_string(&profile) {
                    store.write(json);
                }
            }
            PermissionScope::Session(server) => {
                self.session
                    .retain(|(id, old)| *id != server || old.host != choice.host);
                push_bounded(&mut self.session, (server, choice));
            }
            PermissionScope::VisitOnly => {}
        }
    }

    pub(crate) fn clear_session(&mut self, server: &str) {
        self.session.retain(|(id, _)| id != server);
    }

    fn auto_fingerprint(
        &mut self,
        scope: &PermissionScope,
        host: &str,
        request: &ClientCertRequest,
        now: Instant,
    ) -> Option<String> {
        let fingerprint = self.fingerprint(scope, host)?;
        if !request
            .certs
            .iter()
            .any(|cert| cert.fingerprint == fingerprint)
        {
            return None;
        }
        self.attempts.retain(|_, times| {
            times.retain(|&at| now.saturating_duration_since(at) < AUTO_WINDOW);
            !times.is_empty()
        });
        if self.attempts.capacity() > 4 * self.attempts.len().max(16) {
            self.attempts.shrink_to(2 * self.attempts.len().max(16));
        }
        if self.attempts.len() >= 2 * MAX_SAVED && !self.attempts.contains_key(host) {
            return None;
        }
        let times = self.attempts.entry(host.to_owned()).or_default();
        if times.len() >= AUTO_LIMIT {
            return None;
        }
        times.push_back(now);
        Some(fingerprint)
    }
}

fn read_profile(store: &dyn ClientCertStore) -> VecDeque<SavedChoice> {
    let entries: Vec<serde_json::Value> = store
        .read()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    let mut profile = VecDeque::new();
    for mut choice in entries
        .into_iter()
        .filter_map(|entry| serde_json::from_value::<SavedChoice>(entry).ok())
    {
        let host = sanitize_single_line_prompt(&choice.host, MAX_ENDPOINT);
        if host != choice.host || !valid_endpoint(&host) || !valid_fingerprint(&choice.fingerprint)
        {
            continue;
        }
        choice.host = host;
        choice.subject = sanitize_single_line_prompt(&choice.subject, MAX_FIELD);
        choice.issuer = sanitize_single_line_prompt(&choice.issuer, MAX_FIELD);
        push_bounded(&mut profile, choice);
    }
    profile
}

fn valid_fingerprint(fingerprint: &str) -> bool {
    fingerprint.len() == 64
        && fingerprint
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn valid_endpoint(endpoint: &str) -> bool {
    let Some((host, port)) = endpoint.rsplit_once(':') else {
        return false;
    };
    if !port
        .parse::<std::num::NonZeroU16>()
        .is_ok_and(|value| value.to_string() == port)
    {
        return false;
    }
    if let Some(host) = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
    {
        return host.parse::<Ipv6Addr>().is_ok_and(|ip| {
            if ip.to_ipv4_mapped().is_some() {
                // The engine's URL host formatter uses hex for mapped IPv6 addresses.
                let segments = ip.segments();
                format!("::ffff:{:x}:{:x}", segments[6], segments[7]) == host
            } else {
                ip.to_string() == host
            }
        });
    }
    host.parse::<Ipv4Addr>()
        .is_ok_and(|ip| ip.to_string() == host)
        || valid_dns_host(host)
}

fn valid_dns_host(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    // A numeric final label is an IPv4 candidate under the URL host parser, not a DNS name.
    let last = host.rsplit('.').next().unwrap_or_default();
    if last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return false;
    }
    host.len() <= 253 && host.split('.').all(valid_dns_label)
}

fn valid_dns_label(label: &str) -> bool {
    // The engine's URL host parser accepts underscores in names used on intranets.
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
}

fn push_bounded<T>(entries: &mut VecDeque<T>, value: T) {
    if entries.len() == MAX_SAVED {
        entries.pop_front();
    }
    entries.push_back(value);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RememberClientCert {
    Unavailable,
    Once,
    Remember,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueuedClientCert {
    pub host: String,
    pub request: ClientCertRequest,
    pub selected: Option<usize>,
    pub remember: RememberClientCert,
    input: InputGuard,
    extra_ids: VecDeque<u64>,
}

impl QueuedPrompt for QueuedClientCert {
    fn primary_id(&self) -> u64 {
        self.request.id
    }
    fn extra_ids(&self) -> &VecDeque<u64> {
        &self.extra_ids
    }
    fn input(&self) -> InputGuard {
        self.input
    }
    fn input_mut(&mut self) -> &mut InputGuard {
        &mut self.input
    }
}

impl QueuedClientCert {
    pub fn armed(&self) -> bool {
        self.input.is_live()
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct ClientCertTab {
    gate: PromptQueueGate<QueuedClientCert>,
    dismissed: HashSet<String>,
}

impl ClientCertTab {
    pub(crate) fn estimated_bytes(&self) -> usize {
        let queue_bytes = match &self.gate {
            PromptQueueGate::Idle => 0,
            PromptQueueGate::Prompting { queue } => {
                queue.capacity() * size_of::<QueuedClientCert>()
                    + queue
                        .iter()
                        .map(|entry| {
                            entry.host.capacity()
                                + entry.request.heap_bytes()
                                + entry.extra_ids.capacity() * size_of::<u64>()
                        })
                        .sum::<usize>()
            }
        };
        size_of::<Self>()
            + queue_bytes
            + self.dismissed.capacity() * size_of::<String>()
            + self.dismissed.iter().map(String::capacity).sum::<usize>()
    }

    pub(crate) fn clear_dismissed(&mut self) {
        self.dismissed = HashSet::new();
    }

    fn enqueue(
        &mut self,
        host: String,
        request: ClientCertRequest,
        remember: RememberClientCert,
        now: Instant,
    ) -> Option<u64> {
        if let PromptQueueGate::Prompting { queue } = &mut self.gate {
            if queue.iter().any(|entry| {
                entry.request.id == request.id || entry.extra_ids.contains(&request.id)
            }) {
                return None;
            }
            if queue
                .iter()
                .map(|entry| 1 + entry.extra_ids.len())
                .sum::<usize>()
                >= MAX_PENDING
            {
                return Some(request.id);
            }
            if let Some(entry) = queue.iter_mut().find(|entry| entry.host == host) {
                entry.extra_ids.push_back(request.id);
                return None;
            }
        }
        self.gate.push_entry(QueuedClientCert {
            host,
            request,
            selected: None,
            remember,
            input: InputGuard::arm(now),
            extra_ids: VecDeque::new(),
        });
        None
    }
}

impl TabPromptState {
    pub fn client_cert(&self) -> Option<&QueuedClientCert> {
        self.client_certs.as_ref()?.gate.active()
    }

    pub fn client_certs_waiting(&self) -> usize {
        self.client_certs
            .as_ref()
            .map_or(0, |certs| certs.gate.waiting_count())
    }

    pub(crate) fn tick_client_cert(&mut self, now: Instant) -> bool {
        self.client_certs
            .as_mut()
            .is_some_and(|certs| match &mut certs.gate {
                PromptQueueGate::Idle => false,
                PromptQueueGate::Prompting { queue } => {
                    queue.front_mut().is_some_and(|q| q.input.tick(now))
                }
            })
    }

    pub(crate) fn rearm_client_cert(&mut self, now: Instant) {
        if let Some(certs) = &mut self.client_certs {
            certs.gate.rearm(now);
        }
    }

    pub(crate) fn client_cert_wake_at(&self) -> Option<Instant> {
        self.client_cert().and_then(|q| q.input.wake_at())
    }

    pub(crate) fn drain_client_certs(&mut self) -> Vec<u64> {
        self.client_certs
            .as_mut()
            .map_or_else(Vec::new, |certs| certs.gate.drain_all_ids())
    }

    fn guarded_client_cert(&mut self, id: u64) -> Option<&mut QueuedClientCert> {
        let PromptQueueGate::Prompting { queue } = &mut self.client_certs.as_mut()?.gate else {
            return None;
        };
        queue
            .front_mut()
            .filter(|entry| entry.request.id == id && entry.armed())
    }
}

impl BrowserHost {
    pub fn enable_client_certificates(&mut self, store: Option<Box<dyn ClientCertStore>>) {
        self.client_cert_choices = Some(Box::new(ClientCertChoices::new(store)));
    }

    pub(crate) fn on_client_cert_request(
        &mut self,
        tab_id: u64,
        request: ClientCertRequest,
        now: Instant,
    ) -> bool {
        let id = request.id;
        let outcome = self.route_client_cert(tab_id, request, now);
        match outcome {
            ClientCertRoute::Queued => {
                self.reset_zoom_wheel(tab_id);
                true
            }
            ClientCertRoute::Answer(fingerprint) => {
                self.send(HostMsg::AnswerClientCert {
                    tab_id,
                    id,
                    fingerprint,
                    user_cancelled: false,
                });
                false
            }
        }
    }

    fn route_client_cert(
        &mut self,
        tab_id: u64,
        request: ClientCertRequest,
        now: Instant,
    ) -> ClientCertRoute {
        let host = format!("{}:{}", request.host.to_ascii_lowercase(), request.port);
        let Some(choices) = &mut self.client_cert_choices else {
            return ClientCertRoute::Answer(None);
        };
        let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) else {
            return ClientCertRoute::Answer(None);
        };
        if tab.prompts.agent_driven
            || request.is_proxy
            || request.certs.is_empty()
            || tab
                .prompts
                .client_certs
                .as_ref()
                .is_some_and(|certs| certs.dismissed.contains(&host))
        {
            return ClientCertRoute::Answer(None);
        }
        let scope = PermissionScope::from_context(&tab.context);
        if let Some(fingerprint) = choices.auto_fingerprint(&scope, &host, &request, now) {
            return ClientCertRoute::Answer(Some(fingerprint));
        }
        if request.third_party {
            return ClientCertRoute::Answer(None);
        }
        let remember = if choices.can_remember(&scope) {
            RememberClientCert::Once
        } else {
            RememberClientCert::Unavailable
        };
        let certs = tab
            .prompts
            .client_certs
            .get_or_insert_with(Default::default);
        match certs.enqueue(host, request, remember, now) {
            None => ClientCertRoute::Queued,
            Some(_) => ClientCertRoute::Answer(None),
        }
    }

    pub(crate) fn reset_client_certs(&mut self, tab_id: u64) -> bool {
        self.tab_mut(tab_id).is_some_and(|tab| {
            let had_prompt = tab.prompts.client_cert().is_some();
            tab.prompts.client_certs = None;
            had_prompt
        })
    }

    pub fn select_client_cert(&mut self, tab_id: u64, id: u64, index: usize) {
        if let Some(entry) = self
            .tab_mut(tab_id)
            .and_then(|tab| tab.prompts.guarded_client_cert(id))
            && index < entry.request.certs.len()
        {
            entry.selected = Some(index);
        }
    }

    pub fn toggle_remember_client_cert(&mut self, tab_id: u64, id: u64) {
        if let Some(entry) = self
            .tab_mut(tab_id)
            .and_then(|tab| tab.prompts.guarded_client_cert(id))
        {
            entry.remember = match entry.remember {
                RememberClientCert::Once => RememberClientCert::Remember,
                RememberClientCert::Remember => RememberClientCert::Once,
                RememberClientCert::Unavailable => RememberClientCert::Unavailable,
            };
        }
    }

    pub fn answer_client_cert(&mut self, tab_id: u64, id: u64, answer: ClientCertAnswer) {
        let Some(tab) = self.tab_mut(tab_id) else {
            return;
        };
        let Some(entry) = tab
            .prompts
            .client_cert()
            .filter(|entry| entry.request.id == id)
        else {
            return;
        };
        if matches!(answer, ClientCertAnswer::Use { .. })
            && (!entry.armed() || entry.selected.is_none())
        {
            return;
        }
        let Some(certs) = &mut tab.prompts.client_certs else {
            return;
        };
        let Some((entry, ids)) = certs.gate.take_active(id, Instant::now()) else {
            return;
        };
        let selected = match answer {
            ClientCertAnswer::Cancel => {
                certs.dismissed.insert(entry.host.clone());
                None
            }
            ClientCertAnswer::Use { .. } => entry
                .selected
                .and_then(|index| entry.request.certs.get(index)),
        };
        let scope = PermissionScope::from_context(&tab.context);
        if entry.remember == RememberClientCert::Remember
            && let ClientCertAnswer::Use { saved_at } = answer
            && let Some(candidate) = selected
            && let Some(choices) = &mut self.client_cert_choices
        {
            choices.save(scope, saved_choice(entry.host, candidate, saved_at));
        }
        for id in ids {
            let fingerprint = selected.map(|cert| cert.fingerprint.clone());
            self.send(HostMsg::AnswerClientCert {
                tab_id,
                id,
                fingerprint,
                // Automatic declines (including third-party and budget decisions) never
                // suppress a future prompt; only an explicit user cancellation does.
                user_cancelled: answer == ClientCertAnswer::Cancel,
            });
        }
    }
}

enum ClientCertRoute {
    Queued,
    Answer(Option<String>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ClientCertAnswer {
    Cancel,
    Use { saved_at: i64 },
}

fn saved_choice(host: String, cert: &ClientCertCandidate, saved_at: i64) -> SavedChoice {
    SavedChoice {
        host,
        fingerprint: cert.fingerprint.clone(),
        subject: cert.subject.clone(),
        issuer: cert.issuer.clone(),
        not_after: cert.not_after,
        saved_at,
    }
}
