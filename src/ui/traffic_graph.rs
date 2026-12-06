//! Interactive App <-> Destination Network Traffic Graph + Bandwidth Timeline!
//!
//! Features:
//! - Columns (bipartite App -> Destination) & Radial topology layouts
//! - Group destinations by `IP / Domain` OR `Provider / ASN`
//! - Pan, mouse-wheel zoom, drag individual nodes
//! - Smooth 60Hz animated directional pulse dots along active edges
//! - Dashed red edges for blocked rules, amber glow for temporary blocks
//! - Click any App, Destination, or Edge -> live side Inspector with 1-click Perm / Temp Block!
use crate::core::rule_engine::{AccessRule, FlowQuery};
use crate::telemetry::{HubCommand, TelemetryHub, TelemetrySnapshot};
use crate::types::{Direction, GraphStyle, ProtocolType, RuleAction, RuleDirection, TimeAxisMode};
use crate::ui::charts::{
    badge_pill, format_bytes, format_rate, graph_style_picker, oscilloscope_multi_log,
    time_axis_toggle,
};
use crate::ui::theme::{mono, prop, with_alpha, ThemePalette};
use eframe::egui::{self, Align2, Color32, Pos2, Rounding, Sense, Stroke, Vec2};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};

// ── Reusable Calm Slot-Stable Ordering (EMA + Linger + Hysteresis) ──────────

/// Configuration controlling how calmly a list of keyed items updates its visual slot order.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CalmPolicy {
    pub max_slots: usize,
    pub reorder_interval_secs: f64,
    pub replace_interval_secs: f64,
    pub linger_secs: f64,
    pub hysteresis_ratio: f64,
    pub min_score_delta: f64,
    pub ema_tau_secs: f64,
}

#[derive(Debug, Clone)]
pub(crate) struct RankSample<T> {
    pub key: String,
    pub rate: f64,
    pub bytes: u64,
    pub conns: usize,
    pub data: T,
}

#[derive(Debug, Clone)]
pub(crate) struct StableEntry<T> {
    pub key: String,
    pub data: T,
    pub ema_rate: f64,
    pub raw_rate: f64,
    pub bytes: u64,
    pub conns: usize,
    pub last_seen: f64,
    pub stale: bool,
}

/// Maintains deterministic, low-jitter slot positions for live network entities.
///
/// Key properties:
/// - **Deterministic**: backed by `BTreeMap` with explicit key tie-breaking (zero `HashMap` shuffle).
/// - **Slot-stable**: live items stay in their existing slots; expired slots are reused in-place.
/// - **Linger grace period**: briefly dropped flows remain dimmed (`stale = true`) instead of blinking.
/// - **EMA + Hysteresis + Cooldown**: small bursty keepalives cannot swap rows or evict active items.
/// - **Hover / Pin freeze**: callers can freeze membership and/or ordering while refreshing values in-place.
#[derive(Debug, Clone)]
pub(crate) struct StableSlotOrder<T> {
    order: Vec<String>,
    entries: BTreeMap<String, StableEntry<T>>,
    last_update_at: Option<f64>,
    last_reorder_at: f64,
    last_replace_at: f64,
    initialized: bool,
}

impl<T> Default for StableSlotOrder<T> {
    fn default() -> Self {
        Self {
            order: Vec::new(),
            entries: BTreeMap::new(),
            last_update_at: None,
            last_reorder_at: 0.0,
            last_replace_at: 0.0,
            initialized: false,
        }
    }
}

#[inline]
fn sanitize_rate(rate: f64) -> f64 {
    if rate.is_finite() && rate > 0.0 {
        rate
    } else {
        0.0
    }
}

#[inline]
fn compute_rank_score(ema_rate: f64, bytes: u64, conns: usize) -> f64 {
    sanitize_rate(ema_rate) + (bytes as f64) * 0.002 + (conns as f64) * 25.0
}

fn canonical_entry_cmp<T>(a: &StableEntry<T>, b: &StableEntry<T>) -> Ordering {
    let ar = if a.ema_rate >= 1.0 { a.ema_rate } else { 0.0 };
    let br = if b.ema_rate >= 1.0 { b.ema_rate } else { 0.0 };
    a.stale
        .cmp(&b.stale)
        .then_with(|| br.partial_cmp(&ar).unwrap_or(Ordering::Equal))
        .then_with(|| b.bytes.cmp(&a.bytes))
        .then_with(|| b.conns.cmp(&a.conns))
        .then_with(|| a.key.cmp(&b.key))
}

impl<T> StableSlotOrder<T> {
    pub(crate) fn reset(&mut self) {
        self.order.clear();
        self.entries.clear();
        self.last_update_at = None;
        self.last_reorder_at = 0.0;
        self.last_replace_at = 0.0;
        self.initialized = false;
    }

    pub(crate) fn ordered_entries(&self) -> impl Iterator<Item = &StableEntry<T>> {
        self.order.iter().filter_map(|k| self.entries.get(k))
    }

    #[cfg(test)]
    pub(crate) fn ordered_keys(&self) -> &[String] {
        &self.order
    }

    pub(crate) fn get(&self, key: &str) -> Option<&StableEntry<T>> {
        self.entries.get(key)
    }

    pub(crate) fn len(&self) -> usize {
        self.order.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    pub(crate) fn contains_visible(&self, key: &str) -> bool {
        self.order.iter().any(|k| k == key)
    }

    pub(crate) fn iter_entries_mut(&mut self) -> impl Iterator<Item = &mut StableEntry<T>> {
        self.entries.values_mut()
    }

    /// Count how many currently live entries are NOT yet shown in `order` (e.g. deferred during hover).
    pub(crate) fn pending_live_count(&self) -> usize {
        let visible: BTreeSet<&str> = self.order.iter().map(String::as_str).collect();
        self.entries
            .values()
            .filter(|e| !e.stale && !visible.contains(e.key.as_str()))
            .count()
    }

    /// Immediately prune non-pinned stale entries and re-sort by current activity with deterministic tie-breaking.
    pub(crate) fn force_resort(&mut self, now: f64, policy: CalmPolicy, pinned_keys: &[&str]) {
        let mut keys: Vec<String> = self
            .entries
            .iter()
            .filter(|(k, e)| !e.stale || pinned_keys.contains(&k.as_str()))
            .map(|(k, _)| k.clone())
            .collect();
        keys.sort_by(|ka, kb| canonical_entry_cmp(&self.entries[ka], &self.entries[kb]));
        if keys.len() > policy.max_slots {
            // Keep pinned keys even when truncating to max_slots.
            let mut kept: Vec<String> = Vec::with_capacity(policy.max_slots);
            for k in &keys {
                if kept.len() < policy.max_slots {
                    kept.push(k.clone());
                } else if pinned_keys.contains(&k.as_str()) {
                    if let Some(pos) = kept
                        .iter()
                        .rposition(|x| !pinned_keys.contains(&x.as_str()))
                    {
                        kept[pos] = k.clone();
                    }
                }
            }
            keys = kept;
        }
        self.order = keys;
        self.entries
            .retain(|k, e| !e.stale || self.order.iter().any(|ok| ok == k));
        self.last_reorder_at = now;
        self.last_replace_at = now;
        self.initialized = !self.order.is_empty();
    }

    pub(crate) fn update(
        &mut self,
        now: f64,
        policy: CalmPolicy,
        samples: Vec<RankSample<T>>,
        pinned_keys: &[&str],
        freeze_membership: bool,
        freeze_order: bool,
    ) {
        let dt = self
            .last_update_at
            .map(|prev| (now - prev).clamp(0.0, 30.0))
            .unwrap_or(1.0);
        self.last_update_at = Some(now);
        let alpha = if policy.ema_tau_secs > 0.0 {
            (1.0 - (-dt / policy.ema_tau_secs).exp()).clamp(0.05, 1.0)
        } else {
            1.0
        };

        if !self.initialized {
            self.entries.clear();
            for s in samples {
                let clean = sanitize_rate(s.rate);
                self.entries.insert(
                    s.key.clone(),
                    StableEntry {
                        key: s.key,
                        data: s.data,
                        ema_rate: clean,
                        raw_rate: clean,
                        bytes: s.bytes,
                        conns: s.conns,
                        last_seen: now,
                        stale: false,
                    },
                );
            }
            if !self.entries.is_empty() {
                self.force_resort(now, policy, pinned_keys);
            }
            return;
        }

        let mut live_keys: BTreeSet<String> = BTreeSet::new();
        for s in samples {
            let clean = sanitize_rate(s.rate);
            live_keys.insert(s.key.clone());
            if let Some(e) = self.entries.get_mut(&s.key) {
                let mut ema = e.ema_rate + alpha * (clean - e.ema_rate);
                if clean == 0.0 && ema < 0.5 {
                    ema = 0.0;
                }
                e.data = s.data;
                e.ema_rate = ema;
                e.raw_rate = clean;
                e.bytes = s.bytes;
                e.conns = s.conns;
                e.last_seen = now;
                e.stale = false;
            } else {
                // Dampen single-tick newcomer spikes so transient bursts don't whip the layout.
                let init_ema = if clean > 0.0 { clean * 0.45 } else { 0.0 };
                self.entries.insert(
                    s.key.clone(),
                    StableEntry {
                        key: s.key,
                        data: s.data,
                        ema_rate: init_ema,
                        raw_rate: clean,
                        bytes: s.bytes,
                        conns: s.conns,
                        last_seen: now,
                        stale: false,
                    },
                );
            }
        }

        for (k, e) in self.entries.iter_mut() {
            if !live_keys.contains(k) {
                e.ema_rate *= 1.0 - alpha;
                if e.ema_rate < 0.5 {
                    e.ema_rate = 0.0;
                }
                e.raw_rate = 0.0;
                e.conns = 0;
                e.stale = true;
            }
        }

        if freeze_membership {
            // Keep visible order & membership 100% locked while metrics update calmly in-place.
            return;
        }

        let visible_set: BTreeSet<String> = self.order.iter().cloned().collect();
        let mut waiting: Vec<String> = live_keys
            .iter()
            .filter(|k| !visible_set.contains(*k))
            .cloned()
            .collect();
        waiting.sort_by(|ka, kb| canonical_entry_cmp(&self.entries[ka], &self.entries[kb]));
        let mut waiting_idx = 0usize;

        // 1. Reuse expired slots IN-PLACE so neighboring rows/nodes do not shift at all.
        let mut drop_indices: Vec<usize> = Vec::new();
        for (idx, key) in self.order.iter_mut().enumerate() {
            let expired = self
                .entries
                .get(key)
                .map(|e| {
                    e.stale
                        && (now - e.last_seen) >= policy.linger_secs
                        && !pinned_keys.contains(&key.as_str())
                })
                .unwrap_or(true);
            if expired {
                if waiting_idx < waiting.len() {
                    *key = waiting[waiting_idx].clone();
                    waiting_idx += 1;
                } else {
                    drop_indices.push(idx);
                }
            }
        }
        for idx in drop_indices.into_iter().rev() {
            self.order.remove(idx);
        }

        // 2. Ensure pinned live keys are visible.
        for &pk in pinned_keys {
            if live_keys.contains(pk) && !self.order.iter().any(|k| k == pk) {
                if let Some(wpos) = waiting[waiting_idx..].iter().position(|k| k == pk) {
                    waiting.remove(waiting_idx + wpos);
                }
                if self.order.len() < policy.max_slots {
                    self.order.push(pk.to_string());
                } else if let Some(weak_idx) = self.weakest_unpinned_slot(pinned_keys) {
                    self.order[weak_idx] = pk.to_string();
                }
            }
        }

        // 3. Fill any remaining free slots by appending at the end (no shift of existing items).
        while self.order.len() < policy.max_slots && waiting_idx < waiting.len() {
            self.order.push(waiting[waiting_idx].clone());
            waiting_idx += 1;
        }

        // 4. Trim cleanly if max_slots decreased.
        while self.order.len() > policy.max_slots {
            if let Some(weak_idx) = self.weakest_unpinned_slot(pinned_keys) {
                self.order.remove(weak_idx);
            } else {
                self.order.pop();
            }
        }

        // 5. Calm in-place eviction when full: at most 1 slot replaced per `replace_interval_secs`
        //    and only if the strongest newcomer clearly beats the weakest incumbent (hysteresis).
        if !freeze_order
            && self.order.len() == policy.max_slots
            && waiting_idx < waiting.len()
            && (now - self.last_replace_at) >= policy.replace_interval_secs
        {
            let best_key = &waiting[waiting_idx];
            if let (Some(best), Some(weak_idx)) = (
                self.entries.get(best_key),
                self.weakest_unpinned_slot(pinned_keys),
            ) {
                if let Some(weak) = self.entries.get(&self.order[weak_idx]) {
                    let cand_score = compute_rank_score(best.ema_rate, best.bytes, best.conns);
                    let inc_score = compute_rank_score(weak.ema_rate, weak.bytes, weak.conns);
                    if cand_score > inc_score * policy.hysteresis_ratio + policy.min_score_delta {
                        self.order[weak_idx] = best_key.clone();
                        self.last_replace_at = now;
                    }
                }
            }
        }

        // 6. Periodic hysteresis re-ranking of already-visible slots (adjacent guarded promotion).
        if !freeze_order
            && self.order.len() > 1
            && (now - self.last_reorder_at) >= policy.reorder_interval_secs
        {
            let mut swapped = false;
            for i in 1..self.order.len() {
                let mut j = i;
                while j > 0 {
                    let chal = &self.entries[&self.order[j]];
                    let inc = &self.entries[&self.order[j - 1]];
                    let should_promote = if !chal.stale && inc.stale {
                        true
                    } else if chal.stale {
                        false
                    } else {
                        let cs = compute_rank_score(chal.ema_rate, chal.bytes, chal.conns);
                        let is = compute_rank_score(inc.ema_rate, inc.bytes, inc.conns);
                        cs > is * policy.hysteresis_ratio + policy.min_score_delta
                    };
                    if should_promote {
                        self.order.swap(j, j - 1);
                        swapped = true;
                        j -= 1;
                    } else {
                        break;
                    }
                }
            }
            if swapped {
                self.last_reorder_at = now;
            }
        }

        // 7. Bound internal memory by pruning long-gone off-screen entries.
        let keep_horizon = (policy.linger_secs * 2.0).max(12.0);
        let visible_now: BTreeSet<String> = self.order.iter().cloned().collect();
        self.entries.retain(|k, e| {
            visible_now.contains(k) || live_keys.contains(k) || (now - e.last_seen) <= keep_horizon
        });
    }

    fn weakest_unpinned_slot(&self, pinned_keys: &[&str]) -> Option<usize> {
        self.order
            .iter()
            .enumerate()
            .filter(|(_, k)| !pinned_keys.contains(&k.as_str()))
            .min_by(|(ia, ka), (ib, kb)| {
                let ea = &self.entries[*ka];
                let eb = &self.entries[*kb];
                let sa = compute_rank_score(ea.ema_rate, ea.bytes, ea.conns);
                let sb = compute_rank_score(eb.ema_rate, eb.bytes, eb.conns);
                // Prefer replacing stale slots first, then lowest score, then bottom-most slot.
                eb.stale
                    .cmp(&ea.stale)
                    .then_with(|| sa.partial_cmp(&sb).unwrap_or(Ordering::Equal))
                    .then_with(|| ib.cmp(ia))
            })
            .map(|(idx, _)| idx)
    }
}

const CANVAS_LINGER_SECS: f64 = 6.0;
const INSPECTOR_MAX_SLOTS: usize = 64;

fn canvas_policy(max_slots: usize) -> CalmPolicy {
    CalmPolicy {
        max_slots,
        reorder_interval_secs: 8.0,
        replace_interval_secs: 4.0,
        linger_secs: CANVAS_LINGER_SECS,
        hysteresis_ratio: 1.5,
        min_score_delta: 2048.0,
        ema_tau_secs: 4.5,
    }
}

fn inspector_policy() -> CalmPolicy {
    CalmPolicy {
        max_slots: INSPECTOR_MAX_SLOTS,
        reorder_interval_secs: 15.0,
        replace_interval_secs: 8.0,
        linger_secs: 10.0,
        hysteresis_ratio: 2.0,
        min_score_delta: 4096.0,
        ema_tau_secs: 5.0,
    }
}

/// Deterministic FNV-1a phase offset in `[0.0, 1.0)` keyed by `(app_key, dest_key)`.
fn edge_phase_offset(app_key: &str, dest_key: &str) -> f64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in app_key.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h ^= 0xff;
    h = h.wrapping_mul(0x100000001b3);
    for b in dest_key.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    (h & 0x00ff_ffff) as f64 / 16_777_216.0
}

pub(crate) fn is_blocked_by_rules(
    rules: &[AccessRule],
    process_name: &str,
    process_path: &str,
    remote_ip: &str,
    remote_domain: Option<&str>,
    remote_port: u16,
    protocol: ProtocolType,
) -> bool {
    let q = FlowQuery {
        process_name,
        process_path,
        remote_ip,
        remote_port,
        remote_domain,
        protocol,
        direction: Direction::Outbound,
    };
    rules
        .iter()
        .filter(|r| r.enabled && !r.is_expired() && r.matches_flow(&q))
        .min_by_key(|r| r.rule_id)
        .map(|r| r.action == RuleAction::Block)
        .unwrap_or(false)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FilterSignature {
    grouping: GraphGrouping,
    external_only: bool,
    active_only: bool,
    include_time_wait: bool,
    blocked_only: bool,
    max_apps: usize,
    max_dests: usize,
    adapter_filter: Option<String>,
    search: String,
}

#[derive(Debug, Clone)]
struct AppMeta {
    name: String,
    exe_path: String,
    blocked: bool,
}

#[derive(Debug, Clone)]
struct DestMeta {
    label: String,
    sub: String,
    sample_ip: String,
    provider: String,
    is_local: bool,
    blocked: bool,
}

#[derive(Debug, Clone)]
struct CachedEdge {
    app_key: String,
    dest_key: String,
    rate: f64,
    ema_rate: f64,
    bytes: u64,
    conns: usize,
    blocked: bool,
    inbound_only: bool,
    sample_ip: String,
    sample_proto: ProtocolType,
    ports: Vec<u16>,
    rtt: Option<f32>,
    last_seen: f64,
    stale: bool,
}

#[derive(Debug, Clone)]
struct InspectorDestMeta {
    label: String,
    sample_ip: String,
    provider: String,
    blocked: bool,
    rtt: Option<f32>,
    ports: Vec<u16>,
    sample_proto: ProtocolType,
}

#[derive(Debug, Clone)]
struct InspectorAppMeta {
    name: String,
    exe_path: String,
    sample_ip: String,
    blocked: bool,
    ports: Vec<u16>,
    sample_proto: ProtocolType,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphSubTab {
    Topology,
    Timeline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphGrouping {
    ByIpDomain,
    ByProvider,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphLayoutMode {
    Bipartite,
    Radial,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraphSelection {
    App(String),
    Dest(String),
    Edge { app: String, dest: String },
}

pub struct TrafficGraphState {
    pub sub_tab: GraphSubTab,
    pub grouping: GraphGrouping,
    pub layout: GraphLayoutMode,
    pub external_only: bool,
    pub active_only: bool,
    pub include_time_wait: bool,
    pub blocked_only: bool,
    pub max_apps: usize,
    pub max_dests: usize,
    pub adapter_filter: Option<String>,
    pub search: String,
    pub zoom: f32,
    pub pan: Vec2,
    pub node_offsets: HashMap<String, Vec2>,
    pub dragging_node: Option<String>,
    pub selection: Option<GraphSelection>,
    /// User toggle: freeze topology node slot order & evictions.
    pub pin_layout: bool,
    /// User toggle: freeze Inspector Connected Destinations / Apps list order (new entries append at bottom).
    pub inspector_pin_order: bool,

    // Internal calm-stabilization & animation caches (tick-keyed, zero 60Hz HashMap churn)
    last_snap_tick: Option<u64>,
    last_filter_sig: Option<FilterSignature>,
    last_selection: Option<GraphSelection>,
    last_edge_update_at: Option<f64>,
    last_frame_time: Option<f64>,
    last_canvas_size: Option<Vec2>,
    snap_positions_next_frame: bool,
    canvas_node_hovered: bool,
    canvas_dirty: bool,
    inspector_hovered: bool,
    inspector_dirty: bool,
    force_resort_canvas: bool,
    force_resort_inspector: bool,

    app_order: StableSlotOrder<AppMeta>,
    dest_order: StableSlotOrder<DestMeta>,
    cached_edges: BTreeMap<(String, String), CachedEdge>,
    all_apps_latest: BTreeMap<String, AppMeta>,
    all_dests_latest: BTreeMap<String, DestMeta>,
    inspector_dests: StableSlotOrder<InspectorDestMeta>,
    inspector_apps: StableSlotOrder<InspectorAppMeta>,
    anim_rel_pos: BTreeMap<String, Vec2>,
    anim_radius: BTreeMap<String, f32>,
    edge_phases: BTreeMap<(String, String), f64>,
}

impl Default for TrafficGraphState {
    fn default() -> Self {
        Self {
            sub_tab: GraphSubTab::Topology,
            grouping: GraphGrouping::ByIpDomain,
            layout: GraphLayoutMode::Bipartite,
            external_only: false,
            active_only: true,
            include_time_wait: false,
            blocked_only: false,
            max_apps: 14,
            max_dests: 20,
            adapter_filter: None,
            search: String::new(),
            zoom: 1.0,
            pan: Vec2::ZERO,
            node_offsets: HashMap::new(),
            dragging_node: None,
            selection: None,
            pin_layout: false,
            inspector_pin_order: false,
            last_snap_tick: None,
            last_filter_sig: None,
            last_selection: None,
            last_edge_update_at: None,
            last_frame_time: None,
            last_canvas_size: None,
            snap_positions_next_frame: true,
            canvas_node_hovered: false,
            canvas_dirty: false,
            inspector_hovered: false,
            inspector_dirty: false,
            force_resort_canvas: false,
            force_resort_inspector: false,
            app_order: StableSlotOrder::default(),
            dest_order: StableSlotOrder::default(),
            cached_edges: BTreeMap::new(),
            all_apps_latest: BTreeMap::new(),
            all_dests_latest: BTreeMap::new(),
            inspector_dests: StableSlotOrder::default(),
            inspector_apps: StableSlotOrder::default(),
            anim_rel_pos: BTreeMap::new(),
            anim_radius: BTreeMap::new(),
            edge_phases: BTreeMap::new(),
        }
    }
}

struct AppNode {
    key: String,
    name: String,
    exe_path: String,
    rate: f64,
    ema_rate: f64,
    bytes: u64,
    conns: usize,
    blocked: bool,
    stale: bool,
    pos: Pos2,
    radius: f32,
}

struct DestNode {
    key: String,
    label: String,
    sub: String,
    sample_ip: String,
    provider: String,
    is_local: bool,
    rate: f64,
    bytes: u64,
    conns: usize,
    blocked: bool,
    stale: bool,
    pos: Pos2,
    radius: f32,
}

struct GraphEdge {
    app_idx: usize,
    dest_idx: usize,
    ema_rate: f64,
    bytes: u64,
    blocked: bool,
    inbound_only: bool,
    stale: bool,
}

/// Request raised when user clicks "Custom Rule..." from the graph inspector.
#[derive(Debug, Clone)]
pub struct OpenRuleRequest {
    pub process_path: String,
    pub process_name: String,
    pub remote_ip: Option<String>,
    pub remote_domain: Option<String>,
    pub remote_port: Option<u16>,
}

#[allow(clippy::too_many_arguments)]
pub fn render(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    hub: &TelemetryHub,
    state: &mut TrafficGraphState,
    kill_existing: bool,
    anim_time: f64,
    graph_style: &mut GraphStyle,
    time_axis: &mut TimeAxisMode,
) -> (Option<OpenRuleRequest>, bool) {
    let mut open_rule_req = None;
    let mut style_changed = false;

    // Toolbar
    p.card_frame_compact().show(ui, |ui| {
        ui.spacing_mut().item_spacing.x = 5.0;
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut state.sub_tab, GraphSubTab::Topology, "Interactive Map");
            ui.selectable_value(&mut state.sub_tab, GraphSubTab::Timeline, "Bandwidth Charts");
            ui.separator();

            if state.sub_tab == GraphSubTab::Topology {
                ui.label(egui::RichText::new("Group:").color(p.text_muted).size(11.5));
                ui.selectable_value(&mut state.grouping, GraphGrouping::ByIpDomain, "IP / Domain");
                ui.selectable_value(&mut state.grouping, GraphGrouping::ByProvider, "Provider");
                ui.separator();

                ui.selectable_value(&mut state.layout, GraphLayoutMode::Bipartite, "Columns");
                ui.selectable_value(&mut state.layout, GraphLayoutMode::Radial, "Radial");
                ui.separator();

                ui.checkbox(&mut state.active_only, "Active");
                ui.checkbox(&mut state.include_time_wait, "TIME_WAIT");
                ui.checkbox(&mut state.external_only, "External")
                    .on_hover_text("Show only external internet destinations");
                ui.checkbox(&mut state.blocked_only, "Blocked");
                if !snap.nics.is_empty() {
                    let cur_nic = state.adapter_filter.as_deref().unwrap_or("All NICs");
                    egui::ComboBox::from_id_salt("graph_adapter_filter_cb")
                        .selected_text(egui::RichText::new(cur_nic).size(10.0))
                        .width(96.0)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut state.adapter_filter, None, "All NICs");
                            for nic in &snap.nics {
                                if nic.ips.is_empty() {
                                    continue;
                                }
                                ui.selectable_value(
                                    &mut state.adapter_filter,
                                    Some(nic.name.clone()),
                                    &nic.name,
                                );
                            }
                        });
                }
                ui.separator();

                ui.add(
                    egui::TextEdit::singleline(&mut state.search)
                        .hint_text("Filter app / IP...")
                        .desired_width(114.0),
                );
                if ui
                    .selectable_label(state.pin_layout, "Pin")
                    .on_hover_text("Keep node slot order frozen (new active flows fill open slots)")
                    .clicked()
                {
                    state.pin_layout = !state.pin_layout;
                }
                if ui
                    .button("Sort")
                    .on_hover_text("Re-sort nodes by current traffic and remove idle entries")
                    .clicked()
                {
                    state.force_resort_canvas = true;
                    state.force_resort_inspector = true;
                }
                if ui.button("Reset View").clicked() {
                    state.zoom = 1.0;
                    state.pan = Vec2::ZERO;
                    state.node_offsets.clear();
                    state.snap_positions_next_frame = true;
                }
            }
        });
    });

    ui.add_space(6.0);

    match state.sub_tab {
        GraphSubTab::Topology => {
            open_rule_req = render_topology(ui, p, snap, hub, state, kill_existing, anim_time);
        }
        GraphSubTab::Timeline => {
            style_changed = render_bandwidth_charts(ui, p, snap, graph_style, time_axis);
        }
    }

    (open_rule_req, style_changed)
}

struct RawEdgeAcc {
    rate: f64,
    bytes: u64,
    conns: usize,
    blocked: bool,
    inbound_conns: usize,
    outbound_conns: usize,
    sample_ip: String,
    sample_proto: ProtocolType,
    best_ip_score: f64,
    ports: BTreeSet<u16>,
    rtt_sum: f32,
    rtt_cnt: u32,
}

struct RawAppAcc {
    name: String,
    exe_path: String,
    rate: f64,
    bytes: u64,
    conns: usize,
    blocked: bool,
}

struct RawDestAcc {
    label: String,
    sub: String,
    sample_ip: String,
    best_ip_score: f64,
    has_domain: bool,
    provider: String,
    is_local: bool,
    rate: f64,
    bytes: u64,
    conns: usize,
    blocked: bool,
}

struct RawTopologyAgg {
    apps: BTreeMap<String, RawAppAcc>,
    dests: BTreeMap<String, RawDestAcc>,
    edges: BTreeMap<(String, String), RawEdgeAcc>,
}

fn aggregate_filtered_connections(
    snap: &TelemetrySnapshot,
    state: &TrafficGraphState,
    q: &str,
) -> RawTopologyAgg {
    let mut apps_acc: BTreeMap<String, RawAppAcc> = BTreeMap::new();
    let mut dests_acc: BTreeMap<String, RawDestAcc> = BTreeMap::new();
    let mut edges_acc: BTreeMap<(String, String), RawEdgeAcc> = BTreeMap::new();

    let adapter_ips: Option<Vec<String>> = state.adapter_filter.as_ref().and_then(|name| {
        snap.nics.iter().find(|n| &n.name == name).map(|n| {
            n.ips
                .iter()
                .map(|cidr| cidr.split('/').next().unwrap_or(cidr).to_lowercase())
                .collect()
        })
    });
    let terms: Vec<&str> = q.split_whitespace().collect();

    for c in &snap.connections {
        if c.state.is_listening() || c.remote_port == 0 {
            continue;
        }
        if state.active_only && !c.active {
            continue;
        }
        if !state.include_time_wait && c.state == crate::platform::SocketState::TimeWait {
            continue;
        }
        if state.external_only && c.is_local {
            continue;
        }
        if let Some(ref aips) = adapter_ips {
            let loc = c.local_ip.to_lowercase();
            if !aips.iter().any(|ip| ip == &loc) {
                continue;
            }
        }
        let is_blocked = c.matched_rule_action == Some(RuleAction::Block);
        if state.blocked_only && !is_blocked {
            continue;
        }
        if !terms.is_empty() {
            let hit = terms.iter().all(|term| {
                c.process_name.to_lowercase().contains(term)
                    || c.remote_ip.to_lowercase().contains(term)
                    || c.remote_port.to_string().contains(term)
                    || c.provider.to_lowercase().contains(term)
                    || c.service_name
                        .as_deref()
                        .is_some_and(|s| s.to_lowercase().contains(term))
                    || c.remote_domain
                        .as_deref()
                        .is_some_and(|d| d.to_lowercase().contains(term))
            });
            if !hit {
                continue;
            }
        }

        let app_key = c.process_name.to_lowercase();
        let has_domain = c.remote_domain.is_some();
        let (dest_key, d_label, d_sub) = match state.grouping {
            GraphGrouping::ByIpDomain => {
                let lbl = c
                    .remote_domain
                    .clone()
                    .unwrap_or_else(|| c.remote_ip.clone());
                let sub = if has_domain {
                    format!("{}  ·  {}", c.remote_ip, c.provider)
                } else {
                    c.provider.clone()
                };
                (c.remote_ip.clone(), lbl, sub)
            }
            GraphGrouping::ByProvider => {
                let prov = c.provider.clone();
                (
                    format!("prov:{prov}"),
                    prov,
                    if c.is_local {
                        "Local Network".to_string()
                    } else {
                        "External ASN / Range".to_string()
                    },
                )
            }
        };

        let rate = sanitize_rate(c.tx_rate_bps + c.rx_rate_bps);
        let bytes = c.bytes_sent.saturating_add(c.bytes_recv);
        let ip_score = rate + (bytes as f64) * 0.001;

        let ae = apps_acc.entry(app_key.clone()).or_insert_with(|| RawAppAcc {
            name: c.process_name.clone(),
            exe_path: c.process_path.clone(),
            rate: 0.0,
            bytes: 0,
            conns: 0,
            blocked: false,
        });
        if !c.process_path.is_empty() && (ae.exe_path.is_empty() || c.process_path < ae.exe_path) {
            ae.exe_path = c.process_path.clone();
        }
        ae.rate += rate;
        ae.bytes = ae.bytes.saturating_add(bytes);
        ae.conns += 1;
        ae.blocked |= is_blocked;

        let de = dests_acc.entry(dest_key.clone()).or_insert_with(|| RawDestAcc {
            label: d_label.clone(),
            sub: d_sub.clone(),
            sample_ip: c.remote_ip.clone(),
            best_ip_score: ip_score,
            has_domain,
            provider: c.provider.clone(),
            is_local: c.is_local,
            rate: 0.0,
            bytes: 0,
            conns: 0,
            blocked: false,
        });
        if state.grouping == GraphGrouping::ByIpDomain {
            if has_domain && (!de.has_domain || d_label < de.label) {
                de.label = d_label;
                de.sub = d_sub;
                de.has_domain = true;
            }
        } else if ip_score > de.best_ip_score
            || ((ip_score - de.best_ip_score).abs() < f64::EPSILON && c.remote_ip < de.sample_ip)
        {
            de.best_ip_score = ip_score;
            de.sample_ip = c.remote_ip.clone();
        }
        de.rate += rate;
        de.bytes = de.bytes.saturating_add(bytes);
        de.conns += 1;
        de.blocked |= is_blocked;

        let ee = edges_acc.entry((app_key, dest_key)).or_insert_with(|| RawEdgeAcc {
            rate: 0.0,
            bytes: 0,
            conns: 0,
            blocked: false,
            inbound_conns: 0,
            outbound_conns: 0,
            sample_ip: c.remote_ip.clone(),
            sample_proto: c.protocol,
            best_ip_score: ip_score,
            ports: BTreeSet::new(),
            rtt_sum: 0.0,
            rtt_cnt: 0,
        });
        if ip_score > ee.best_ip_score
            || ((ip_score - ee.best_ip_score).abs() < f64::EPSILON && c.remote_ip < ee.sample_ip)
        {
            ee.best_ip_score = ip_score;
            ee.sample_ip = c.remote_ip.clone();
            ee.sample_proto = c.protocol;
        }
        ee.rate += rate;
        ee.bytes = ee.bytes.saturating_add(bytes);
        ee.conns += 1;
        ee.blocked |= is_blocked;
        if c.direction == crate::types::Direction::Inbound {
            ee.inbound_conns += 1;
        } else {
            ee.outbound_conns += 1;
        }
        ee.ports.insert(c.remote_port);
        if let Some(r) = c.rtt_ms {
            ee.rtt_sum += r;
            ee.rtt_cnt += 1;
        }
    }

    RawTopologyAgg {
        apps: apps_acc,
        dests: dests_acc,
        edges: edges_acc,
    }
}

fn sync_inspector_from_cache(
    snap: &TelemetrySnapshot,
    state: &mut TrafficGraphState,
    anim_time: f64,
    freeze_membership: bool,
    freeze_order: bool,
) {
    let pol = inspector_policy();
    match state.selection.clone() {
        Some(GraphSelection::App(ref ak)) => {
            let samples: Vec<RankSample<InspectorDestMeta>> = state
                .cached_edges
                .values()
                .filter(|e| !e.stale && e.app_key == *ak)
                .map(|e| {
                    let dm = state
                        .all_dests_latest
                        .get(&e.dest_key)
                        .or_else(|| state.dest_order.get(&e.dest_key).map(|se| &se.data));
                    let label = dm
                        .map(|d| d.label.clone())
                        .unwrap_or_else(|| e.sample_ip.clone());
                    let provider = dm.map(|d| d.provider.clone()).unwrap_or_default();
                    RankSample {
                        key: e.dest_key.clone(),
                        rate: e.rate,
                        bytes: e.bytes,
                        conns: e.conns,
                        data: InspectorDestMeta {
                            label,
                            sample_ip: e.sample_ip.clone(),
                            provider,
                            blocked: e.blocked,
                            rtt: e.rtt,
                            ports: e.ports.clone(),
                            sample_proto: e.sample_proto,
                        },
                    }
                })
                .collect();
            state.inspector_dests.update(
                anim_time,
                pol,
                samples,
                &[],
                freeze_membership,
                freeze_order,
            );
            if state.force_resort_inspector {
                state.inspector_dests.force_resort(anim_time, pol, &[]);
                state.force_resort_inspector = false;
            }
            // Refresh blocked color on lingering entries so blocking & killing a socket shows red immediately.
            let (app_name, app_path) = state
                .all_apps_latest
                .get(ak)
                .or_else(|| state.app_order.get(ak).map(|se| &se.data))
                .map(|a| (a.name.clone(), a.exe_path.clone()))
                .unwrap_or_else(|| (ak.clone(), String::new()));
            for entry in state.inspector_dests.iter_entries_mut() {
                if entry.stale {
                    let dom = (entry.data.label != entry.data.sample_ip
                        && !entry.key.starts_with("prov:"))
                    .then_some(entry.data.label.as_str());
                    let port = entry.data.ports.first().copied().unwrap_or(0);
                    entry.data.blocked = is_blocked_by_rules(
                        &snap.rules,
                        &app_name,
                        &app_path,
                        &entry.data.sample_ip,
                        dom,
                        port,
                        entry.data.sample_proto,
                    );
                }
            }
        }
        Some(GraphSelection::Dest(ref dk)) => {
            let samples: Vec<RankSample<InspectorAppMeta>> = state
                .cached_edges
                .values()
                .filter(|e| !e.stale && e.dest_key == *dk)
                .map(|e| {
                    let am = state
                        .all_apps_latest
                        .get(&e.app_key)
                        .or_else(|| state.app_order.get(&e.app_key).map(|se| &se.data));
                    let name = am
                        .map(|a| a.name.clone())
                        .unwrap_or_else(|| e.app_key.clone());
                    let exe_path = am.map(|a| a.exe_path.clone()).unwrap_or_default();
                    RankSample {
                        key: e.app_key.clone(),
                        rate: e.rate,
                        bytes: e.bytes,
                        conns: e.conns,
                        data: InspectorAppMeta {
                            name,
                            exe_path,
                            sample_ip: e.sample_ip.clone(),
                            blocked: e.blocked,
                            ports: e.ports.clone(),
                            sample_proto: e.sample_proto,
                        },
                    }
                })
                .collect();
            state.inspector_apps.update(
                anim_time,
                pol,
                samples,
                &[],
                freeze_membership,
                freeze_order,
            );
            if state.force_resort_inspector {
                state.inspector_apps.force_resort(anim_time, pol, &[]);
                state.force_resort_inspector = false;
            }
            let dom_owned = state
                .all_dests_latest
                .get(dk)
                .or_else(|| state.dest_order.get(dk).map(|se| &se.data))
                .and_then(|d| {
                    (d.label != d.sample_ip && !dk.starts_with("prov:")).then(|| d.label.clone())
                });
            for entry in state.inspector_apps.iter_entries_mut() {
                if entry.stale {
                    let port = entry.data.ports.first().copied().unwrap_or(0);
                    entry.data.blocked = is_blocked_by_rules(
                        &snap.rules,
                        &entry.data.name,
                        &entry.data.exe_path,
                        &entry.data.sample_ip,
                        dom_owned.as_deref(),
                        port,
                        entry.data.sample_proto,
                    );
                }
            }
        }
        Some(GraphSelection::Edge { .. }) | None => {
            state.force_resort_inspector = false;
        }
    }
}

fn render_topology(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    hub: &TelemetryHub,
    state: &mut TrafficGraphState,
    kill_existing: bool,
    anim_time: f64,
) -> Option<OpenRuleRequest> {
    let frame_dt = state
        .last_frame_time
        .map(|prev| (anim_time - prev).clamp(0.0, 0.1))
        .unwrap_or(0.0);
    state.last_frame_time = Some(anim_time);

    let q = state.search.trim().to_lowercase();
    let filter_sig = FilterSignature {
        grouping: state.grouping,
        external_only: state.external_only,
        active_only: state.active_only,
        include_time_wait: state.include_time_wait,
        blocked_only: state.blocked_only,
        max_apps: state.max_apps,
        max_dests: state.max_dests,
        adapter_filter: state.adapter_filter.clone(),
        search: q.clone(),
    };

    let filter_changed = state.last_filter_sig.as_ref() != Some(&filter_sig);
    let tick_changed = state.last_snap_tick != Some(snap.tick);
    let sel_changed = state.last_selection != state.selection;

    if filter_changed {
        state.app_order.reset();
        state.dest_order.reset();
        state.cached_edges.clear();
        state.all_apps_latest.clear();
        state.all_dests_latest.clear();
        state.inspector_dests.reset();
        state.inspector_apps.reset();
        state.anim_rel_pos.clear();
        state.anim_radius.clear();
        state.edge_phases.clear();
        state.last_edge_update_at = None;
        state.snap_positions_next_frame = true;
        state.canvas_dirty = false;
        state.inspector_dirty = false;
        state.last_filter_sig = Some(filter_sig);
    }

    let canvas_freeze_member = state.dragging_node.is_some() || state.canvas_node_hovered;
    let canvas_freeze_order = canvas_freeze_member || state.pin_layout;
    let insp_freeze_member = state.inspector_hovered;
    let insp_freeze_order = insp_freeze_member || state.inspector_pin_order;

    let need_canvas_sync = filter_changed
        || tick_changed
        || state.force_resort_canvas
        || (state.canvas_dirty && !canvas_freeze_member);
    let need_insp_sync = filter_changed
        || tick_changed
        || sel_changed
        || state.force_resort_inspector
        || (state.inspector_dirty && !insp_freeze_member);

    // Only rebuild & stabilize snapshot maps on new telemetry ticks / filter / selection changes (NOT 60x/s!).
    if need_canvas_sync || need_insp_sync {
        if filter_changed || tick_changed || state.last_snap_tick.is_none() {
            let RawTopologyAgg {
                apps: apps_acc,
                dests: dests_acc,
                edges: edges_acc,
            } = aggregate_filtered_connections(snap, state, &q);

            state.all_apps_latest.clear();
            let app_samples: Vec<RankSample<AppMeta>> = apps_acc
                .into_iter()
                .map(|(k, a)| {
                    let meta = AppMeta {
                        name: a.name,
                        exe_path: a.exe_path,
                        blocked: a.blocked,
                    };
                    state.all_apps_latest.insert(k.clone(), meta.clone());
                    RankSample {
                        key: k,
                        rate: a.rate,
                        bytes: a.bytes,
                        conns: a.conns,
                        data: meta,
                    }
                })
                .collect();

            state.all_dests_latest.clear();
            let dest_samples: Vec<RankSample<DestMeta>> = dests_acc
                .into_iter()
                .map(|(k, d)| {
                    let meta = DestMeta {
                        label: d.label,
                        sub: d.sub,
                        sample_ip: d.sample_ip,
                        provider: d.provider,
                        is_local: d.is_local,
                        blocked: d.blocked,
                    };
                    state.all_dests_latest.insert(k.clone(), meta.clone());
                    RankSample {
                        key: k,
                        rate: d.rate,
                        bytes: d.bytes,
                        conns: d.conns,
                        data: meta,
                    }
                })
                .collect();

            // Update edge cache with EMA smoothing & short linger for recently closed flows.
            let edge_dt = state
                .last_edge_update_at
                .map(|prev| (anim_time - prev).clamp(0.0, 30.0))
                .unwrap_or(1.0);
            state.last_edge_update_at = Some(anim_time);
            let edge_alpha = (1.0 - (-edge_dt / 4.5).exp()).clamp(0.05, 1.0);
            let had_edges = !state.cached_edges.is_empty();
            let mut live_edge_keys: BTreeSet<(String, String)> = BTreeSet::new();

            for ((ak, dk), ea) in edges_acc {
                let key = (ak.clone(), dk.clone());
                live_edge_keys.insert(key.clone());
                let ports: Vec<u16> = ea.ports.into_iter().take(8).collect();
                let rtt = (ea.rtt_cnt > 0).then(|| ea.rtt_sum / ea.rtt_cnt as f32);
                if let Some(ce) = state.cached_edges.get_mut(&key) {
                    let mut ema = ce.ema_rate + edge_alpha * (ea.rate - ce.ema_rate);
                    if ea.rate == 0.0 && ema < 0.5 {
                        ema = 0.0;
                    }
                    ce.rate = ea.rate;
                    ce.ema_rate = ema;
                    ce.bytes = ea.bytes;
                    ce.conns = ea.conns;
                    ce.blocked = ea.blocked;
                    ce.inbound_only = ea.inbound_conns > 0 && ea.outbound_conns == 0;
                    ce.sample_ip = ea.sample_ip;
                    ce.sample_proto = ea.sample_proto;
                    ce.ports = ports;
                    ce.rtt = rtt;
                    ce.last_seen = anim_time;
                    ce.stale = false;
                } else {
                    let init_ema = if had_edges { ea.rate * 0.45 } else { ea.rate };
                    state.cached_edges.insert(
                        key,
                        CachedEdge {
                            app_key: ak,
                            dest_key: dk,
                            rate: ea.rate,
                            ema_rate: init_ema,
                            bytes: ea.bytes,
                            conns: ea.conns,
                            blocked: ea.blocked,
                            inbound_only: ea.inbound_conns > 0 && ea.outbound_conns == 0,
                            sample_ip: ea.sample_ip,
                            sample_proto: ea.sample_proto,
                            ports,
                            rtt,
                            last_seen: anim_time,
                            stale: false,
                        },
                    );
                }
            }

            for (k, ce) in state.cached_edges.iter_mut() {
                if !live_edge_keys.contains(k) {
                    ce.ema_rate *= 1.0 - edge_alpha;
                    if ce.ema_rate < 0.5 {
                        ce.ema_rate = 0.0;
                    }
                    ce.rate = 0.0;
                    ce.conns = 0;
                    ce.stale = true;
                    let (aname, apath) = state
                        .all_apps_latest
                        .get(&ce.app_key)
                        .or_else(|| state.app_order.get(&ce.app_key).map(|e| &e.data))
                        .map(|a| (a.name.as_str(), a.exe_path.as_str()))
                        .unwrap_or((ce.app_key.as_str(), ""));
                    let dom = state
                        .all_dests_latest
                        .get(&ce.dest_key)
                        .or_else(|| state.dest_order.get(&ce.dest_key).map(|e| &e.data))
                        .and_then(|d| {
                            (d.label != d.sample_ip && !ce.dest_key.starts_with("prov:"))
                                .then_some(d.label.as_str())
                        });
                    let port = ce.ports.first().copied().unwrap_or(0);
                    ce.blocked = is_blocked_by_rules(
                        &snap.rules,
                        aname,
                        apath,
                        &ce.sample_ip,
                        dom,
                        port,
                        ce.sample_proto,
                    );
                }
            }

            let sel_clone = state.selection.clone();
            let pinned_apps: Vec<&str> = match &sel_clone {
                Some(GraphSelection::App(ak)) => vec![ak.as_str()],
                Some(GraphSelection::Edge { app, .. }) => vec![app.as_str()],
                _ => Vec::new(),
            };
            let pinned_dests: Vec<&str> = match &sel_clone {
                Some(GraphSelection::Dest(dk)) => vec![dk.as_str()],
                Some(GraphSelection::Edge { dest, .. }) => vec![dest.as_str()],
                _ => Vec::new(),
            };

            state.app_order.update(
                anim_time,
                canvas_policy(state.max_apps),
                app_samples,
                &pinned_apps,
                canvas_freeze_member,
                canvas_freeze_order,
            );
            state.dest_order.update(
                anim_time,
                canvas_policy(state.max_dests),
                dest_samples,
                &pinned_dests,
                canvas_freeze_member,
                canvas_freeze_order,
            );

            // Refresh blocked status on lingering app & destination nodes against current rules.
            for entry in state.app_order.iter_entries_mut() {
                if entry.stale {
                    let any_edge_blk = state
                        .cached_edges
                        .values()
                        .any(|e| e.app_key == entry.key && e.blocked);
                    entry.data.blocked = any_edge_blk
                        || is_blocked_by_rules(
                            &snap.rules,
                            &entry.data.name,
                            &entry.data.exe_path,
                            "0.0.0.0",
                            None,
                            0,
                            ProtocolType::Tcp,
                        );
                }
            }
            for entry in state.dest_order.iter_entries_mut() {
                if entry.stale {
                    let any_edge_blk = state
                        .cached_edges
                        .values()
                        .any(|e| e.dest_key == entry.key && e.blocked);
                    let dom = (entry.data.label != entry.data.sample_ip
                        && !entry.key.starts_with("prov:"))
                    .then_some(entry.data.label.as_str());
                    entry.data.blocked = any_edge_blk
                        || is_blocked_by_rules(
                            &snap.rules,
                            "*",
                            "*",
                            &entry.data.sample_ip,
                            dom,
                            0,
                            ProtocolType::Tcp,
                        );
                }
            }

            state.cached_edges.retain(|(ak, dk), ce| {
                let is_sel_edge = matches!(
                    &state.selection,
                    Some(GraphSelection::Edge { app, dest }) if app == ak && dest == dk
                );
                let both_visible =
                    state.app_order.contains_visible(ak) && state.dest_order.contains_visible(dk);
                !ce.stale
                    || is_sel_edge
                    || (both_visible
                        && (canvas_freeze_member || (anim_time - ce.last_seen) < CANVAS_LINGER_SECS))
            });

            state.canvas_dirty = canvas_freeze_member;
            state.last_snap_tick = Some(snap.tick);
        } else if state.canvas_dirty && !canvas_freeze_member {
            // Pointer moved off a node after a tick was deferred -> flush slot expiry/newcomers cleanly.
            let RawTopologyAgg {
                apps: apps_acc,
                dests: dests_acc,
                ..
            } = aggregate_filtered_connections(snap, state, &q);
            let app_samples: Vec<RankSample<AppMeta>> = apps_acc
                .into_iter()
                .map(|(k, a)| RankSample {
                    key: k,
                    rate: a.rate,
                    bytes: a.bytes,
                    conns: a.conns,
                    data: AppMeta {
                        name: a.name,
                        exe_path: a.exe_path,
                        blocked: a.blocked,
                    },
                })
                .collect();
            let dest_samples: Vec<RankSample<DestMeta>> = dests_acc
                .into_iter()
                .map(|(k, d)| RankSample {
                    key: k,
                    rate: d.rate,
                    bytes: d.bytes,
                    conns: d.conns,
                    data: DestMeta {
                        label: d.label,
                        sub: d.sub,
                        sample_ip: d.sample_ip,
                        provider: d.provider,
                        is_local: d.is_local,
                        blocked: d.blocked,
                    },
                })
                .collect();
            let sel_clone = state.selection.clone();
            let pinned_apps: Vec<&str> = match &sel_clone {
                Some(GraphSelection::App(ak)) => vec![ak.as_str()],
                Some(GraphSelection::Edge { app, .. }) => vec![app.as_str()],
                _ => Vec::new(),
            };
            let pinned_dests: Vec<&str> = match &sel_clone {
                Some(GraphSelection::Dest(dk)) => vec![dk.as_str()],
                Some(GraphSelection::Edge { dest, .. }) => vec![dest.as_str()],
                _ => Vec::new(),
            };
            state.app_order.update(
                anim_time,
                canvas_policy(state.max_apps),
                app_samples,
                &pinned_apps,
                false,
                canvas_freeze_order,
            );
            state.dest_order.update(
                anim_time,
                canvas_policy(state.max_dests),
                dest_samples,
                &pinned_dests,
                false,
                canvas_freeze_order,
            );
            state.cached_edges.retain(|(ak, dk), ce| {
                let is_sel_edge = matches!(
                    &state.selection,
                    Some(GraphSelection::Edge { app, dest }) if app == ak && dest == dk
                );
                let both_visible =
                    state.app_order.contains_visible(ak) && state.dest_order.contains_visible(dk);
                !ce.stale || is_sel_edge || (both_visible && (anim_time - ce.last_seen) < CANVAS_LINGER_SECS)
            });
            state.canvas_dirty = false;
        }

        if state.force_resort_canvas {
            let sel_clone = state.selection.clone();
            let pinned_apps: Vec<&str> = match &sel_clone {
                Some(GraphSelection::App(ak)) => vec![ak.as_str()],
                Some(GraphSelection::Edge { app, .. }) => vec![app.as_str()],
                _ => Vec::new(),
            };
            let pinned_dests: Vec<&str> = match &sel_clone {
                Some(GraphSelection::Dest(dk)) => vec![dk.as_str()],
                Some(GraphSelection::Edge { dest, .. }) => vec![dest.as_str()],
                _ => Vec::new(),
            };
            state
                .app_order
                .force_resort(anim_time, canvas_policy(state.max_apps), &pinned_apps);
            state
                .dest_order
                .force_resort(anim_time, canvas_policy(state.max_dests), &pinned_dests);
            state.cached_edges.retain(|(ak, dk), ce| {
                let is_sel_edge = matches!(
                    &state.selection,
                    Some(GraphSelection::Edge { app, dest }) if app == ak && dest == dk
                );
                !ce.stale || is_sel_edge
            });
            state.force_resort_canvas = false;
        }

        if sel_changed {
            state.inspector_dests.reset();
            state.inspector_apps.reset();
            state.last_selection = state.selection.clone();
            state.inspector_dirty = false;
        }

        if need_insp_sync {
            let freeze_m = insp_freeze_member && !sel_changed;
            let freeze_o = insp_freeze_order && !sel_changed;
            sync_inspector_from_cache(snap, state, anim_time, freeze_m, freeze_o);
            if tick_changed && freeze_m {
                state.inspector_dirty = true;
            } else if !freeze_m {
                state.inspector_dirty = false;
            }
        }
    }

    let inspector_w = if state.selection.is_some() { 300.0 } else { 0.0 };
    let avail = ui.available_size();
    let canvas_w = (avail.x - inspector_w - if inspector_w > 0.0 { 10.0 } else { 0.0 }).max(260.0);
    let canvas_h = avail.y.max(360.0);
    let cur_canvas_size = Vec2::new(canvas_w, canvas_h);
    let resized = state
        .last_canvas_size
        .map(|prev| (prev - cur_canvas_size).length_sq() > 2.0)
        .unwrap_or(true);
    state.last_canvas_size = Some(cur_canvas_size);
    let snap_pos = state.snap_positions_next_frame || resized;
    state.snap_positions_next_frame = false;
    let smooth_t = if snap_pos || frame_dt <= 0.0 {
        1.0_f32
    } else {
        (1.0 - (-frame_dt as f32 * 7.5).exp()).clamp(0.0, 1.0)
    };

    let mut open_rule_req = None;
    let mut selection_clicked = false;

    ui.horizontal_top(|ui| {
        let (rect, resp) =
            ui.allocate_exact_size(Vec2::new(canvas_w, canvas_h), Sense::click_and_drag());
        let painter = ui.painter_at(rect);

        // Background + subtle dot matrix grid
        painter.rect_filled(rect, Rounding::same(8.0), p.chart_bg);
        let spacing = 28.0 * state.zoom.clamp(0.5, 2.0);
        let mut gx = rect.min.x + (state.pan.x % spacing);
        while gx < rect.max.x {
            let mut gy = rect.min.y + (state.pan.y % spacing);
            while gy < rect.max.y {
                if gx >= rect.min.x && gy >= rect.min.y {
                    painter.circle_filled(Pos2::new(gx, gy), 0.9, with_alpha(p.grid, 180));
                }
                gy += spacing;
            }
            gx += spacing;
        }
        painter.rect_stroke(rect, Rounding::same(8.0), Stroke::new(1.0_f32, p.border));

        // Zoom via mouse wheel over canvas
        if resp.hovered() {
            let scroll = ui.input(|i| i.smooth_scroll_delta.y);
            if scroll.abs() > 0.5 {
                let factor = (1.0 + scroll * 0.0015).clamp(0.85, 1.18);
                state.zoom = (state.zoom * factor).clamp(0.45, 2.5);
            }
        }

        // Compute base node coordinates using smoothed EMA weights and relative position interpolation
        // (pan, zoom, and dragging apply AFTER interpolation so interaction stays instant with zero lag).
        let center = rect.center() + state.pan;
        let zoom_safe = state.zoom.max(0.01);
        let rad_zoom = state.zoom.clamp(0.7, 1.4);

        let max_app_weight = state
            .app_order
            .ordered_entries()
            .map(|e| e.ema_rate.max(e.bytes as f64 * 0.01).max(e.conns as f64))
            .fold(1.0f64, f64::max);
        let max_dest_weight = state
            .dest_order
            .ordered_entries()
            .map(|e| e.ema_rate.max(e.bytes as f64 * 0.01).max(e.conns as f64))
            .fold(1.0f64, f64::max);

        let na = state.app_order.len().max(1);
        let mut app_nodes: Vec<AppNode> = Vec::with_capacity(state.app_order.len());
        let mut app_idx_map: BTreeMap<String, usize> = BTreeMap::new();
        let mut active_anim_ids: BTreeSet<String> = BTreeSet::new();

        for (i, entry) in state.app_order.ordered_entries().enumerate() {
            let id = format!("a:{}", entry.key);
            active_anim_ids.insert(id.clone());
            let target_base = match state.layout {
                GraphLayoutMode::Bipartite => {
                    let span_y = (canvas_h - 90.0) * state.zoom;
                    let step = span_y / na as f32;
                    let y = center.y - span_y * 0.5 + step * (i as f32 + 0.5);
                    let x = center.x - canvas_w * 0.27 * state.zoom;
                    Pos2::new(x, y)
                }
                GraphLayoutMode::Radial => {
                    let rad = (canvas_w.min(canvas_h) * 0.16 * state.zoom).max(55.0);
                    let ang =
                        (i as f32 / na as f32) * std::f32::consts::TAU - std::f32::consts::FRAC_PI_2;
                    Pos2::new(center.x + ang.cos() * rad, center.y + ang.sin() * rad)
                }
            };
            let target_rel = (target_base - center) / zoom_safe;
            let cur_rel = if snap_pos {
                state.anim_rel_pos.insert(id.clone(), target_rel);
                target_rel
            } else {
                let slot = state.anim_rel_pos.entry(id.clone()).or_insert(target_rel);
                let delta = target_rel - *slot;
                if delta.length_sq() < 0.04 {
                    *slot = target_rel;
                } else {
                    *slot += delta * smooth_t;
                }
                *slot
            };

            let w = entry
                .ema_rate
                .max(entry.bytes as f64 * 0.01)
                .max(entry.conns as f64);
            let target_r = 10.0 + ((w / max_app_weight).sqrt() as f32) * 11.0;
            let cur_r = if snap_pos {
                state.anim_radius.insert(id.clone(), target_r);
                target_r
            } else {
                let rslot = state.anim_radius.entry(id.clone()).or_insert(target_r);
                if (target_r - *rslot).abs() < 0.05 {
                    *rslot = target_r;
                } else {
                    *rslot += (target_r - *rslot) * smooth_t;
                }
                *rslot
            };

            let off = state.node_offsets.get(&id).copied().unwrap_or(Vec2::ZERO);
            app_idx_map.insert(entry.key.clone(), i);
            app_nodes.push(AppNode {
                key: entry.key.clone(),
                name: entry.data.name.clone(),
                exe_path: entry.data.exe_path.clone(),
                rate: entry.raw_rate,
                ema_rate: entry.ema_rate,
                bytes: entry.bytes,
                conns: entry.conns,
                blocked: entry.data.blocked,
                stale: entry.stale,
                pos: center + (cur_rel + off) * state.zoom,
                radius: cur_r * rad_zoom,
            });
        }

        let nd = state.dest_order.len().max(1);
        let mut dest_nodes: Vec<DestNode> = Vec::with_capacity(state.dest_order.len());
        let mut dest_idx_map: BTreeMap<String, usize> = BTreeMap::new();

        for (i, entry) in state.dest_order.ordered_entries().enumerate() {
            let id = format!("d:{}", entry.key);
            active_anim_ids.insert(id.clone());
            let target_base = match state.layout {
                GraphLayoutMode::Bipartite => {
                    let span_y = (canvas_h - 80.0) * state.zoom;
                    let step = span_y / nd as f32;
                    let y = center.y - span_y * 0.5 + step * (i as f32 + 0.5);
                    let x = center.x + canvas_w * 0.24 * state.zoom;
                    Pos2::new(x, y)
                }
                GraphLayoutMode::Radial => {
                    let rad = (canvas_w.min(canvas_h) * 0.39 * state.zoom).max(145.0);
                    let ang =
                        (i as f32 / nd as f32) * std::f32::consts::TAU - std::f32::consts::FRAC_PI_2;
                    Pos2::new(center.x + ang.cos() * rad, center.y + ang.sin() * rad)
                }
            };
            let target_rel = (target_base - center) / zoom_safe;
            let cur_rel = if snap_pos {
                state.anim_rel_pos.insert(id.clone(), target_rel);
                target_rel
            } else {
                let slot = state.anim_rel_pos.entry(id.clone()).or_insert(target_rel);
                let delta = target_rel - *slot;
                if delta.length_sq() < 0.04 {
                    *slot = target_rel;
                } else {
                    *slot += delta * smooth_t;
                }
                *slot
            };

            let w = entry
                .ema_rate
                .max(entry.bytes as f64 * 0.01)
                .max(entry.conns as f64);
            let target_r = 8.0 + ((w / max_dest_weight).sqrt() as f32) * 10.0;
            let cur_r = if snap_pos {
                state.anim_radius.insert(id.clone(), target_r);
                target_r
            } else {
                let rslot = state.anim_radius.entry(id.clone()).or_insert(target_r);
                if (target_r - *rslot).abs() < 0.05 {
                    *rslot = target_r;
                } else {
                    *rslot += (target_r - *rslot) * smooth_t;
                }
                *rslot
            };

            let off = state.node_offsets.get(&id).copied().unwrap_or(Vec2::ZERO);
            dest_idx_map.insert(entry.key.clone(), i);
            dest_nodes.push(DestNode {
                key: entry.key.clone(),
                label: entry.data.label.clone(),
                sub: entry.data.sub.clone(),
                sample_ip: entry.data.sample_ip.clone(),
                provider: entry.data.provider.clone(),
                is_local: entry.data.is_local,
                rate: entry.raw_rate,
                bytes: entry.bytes,
                conns: entry.conns,
                blocked: entry.data.blocked,
                stale: entry.stale,
                pos: center + (cur_rel + off) * state.zoom,
                radius: cur_r * rad_zoom,
            });
        }

        state.anim_rel_pos.retain(|k, _| active_anim_ids.contains(k));
        state.anim_radius.retain(|k, _| active_anim_ids.contains(k));

        // Deterministic sorted edge list (`cached_edges` is a BTreeMap keyed by `(app_key, dest_key)`).
        let mut edges: Vec<GraphEdge> = Vec::new();
        let mut active_phase_keys: BTreeSet<(String, String)> = BTreeSet::new();
        for ((ak, dk), ce) in &state.cached_edges {
            if let (Some(&ai), Some(&di)) = (app_idx_map.get(ak), dest_idx_map.get(dk)) {
                active_phase_keys.insert((ak.clone(), dk.clone()));
                edges.push(GraphEdge {
                    app_idx: ai,
                    dest_idx: di,
                    ema_rate: ce.ema_rate,
                    bytes: ce.bytes,
                    blocked: ce.blocked,
                    inbound_only: ce.inbound_only,
                    stale: ce.stale,
                });
            }
        }
        state
            .edge_phases
            .retain(|k, _| active_phase_keys.contains(k));

        // Freeze canvas slots while the user hovers directly over a node so click targets never slip away.
        state.canvas_node_hovered = ui
            .input(|i| i.pointer.hover_pos())
            .filter(|pos| rect.contains(*pos))
            .and_then(|pos| hit_test_node_padded(pos, &app_nodes, &dest_nodes, 14.0))
            .is_some();

        // Handle node drag / click / canvas pan
        if resp.drag_started() {
            if let Some(pos) = resp.interact_pointer_pos() {
                state.dragging_node = hit_test_node(pos, &app_nodes, &dest_nodes);
            }
        }
        if resp.dragged() {
            let delta = resp.drag_delta();
            if let Some(ref drag_id) = state.dragging_node {
                let entry = state.node_offsets.entry(drag_id.clone()).or_insert(Vec2::ZERO);
                *entry += delta / state.zoom.max(0.2);
            } else {
                state.pan += delta;
            }
        }
        if resp.drag_stopped() {
            state.dragging_node = None;
        }
        if resp.clicked() {
            if let Some(pos) = resp.interact_pointer_pos() {
                let next_sel = if let Some(hit) = hit_test_node(pos, &app_nodes, &dest_nodes) {
                    if let Some(ak) = hit.strip_prefix("a:") {
                        Some(GraphSelection::App(ak.to_string()))
                    } else {
                        hit.strip_prefix("d:")
                            .map(|dk| GraphSelection::Dest(dk.to_string()))
                    }
                } else {
                    hit_test_edge(pos, &edges, &app_nodes, &dest_nodes).map(|e| {
                        GraphSelection::Edge {
                            app: app_nodes[e.app_idx].key.clone(),
                            dest: dest_nodes[e.dest_idx].key.clone(),
                        }
                    })
                };
                if next_sel != state.selection {
                    state.selection = next_sel;
                    selection_clicked = true;
                }
            }
        }

        if selection_clicked {
            state.inspector_dests.reset();
            state.inspector_apps.reset();
            state.last_selection = state.selection.clone();
            state.inspector_dirty = false;
            sync_inspector_from_cache(snap, state, anim_time, false, false);
        }

        if app_nodes.is_empty() {
            painter.text(
                rect.center(),
                Align2::CENTER_CENTER,
                "No connections match current graph filter.\nUncheck 'Blocked' or 'External' to view all flows.",
                prop(13.0),
                p.text_muted,
            );
        } else {
            // Draw column headers in bipartite mode
            if state.layout == GraphLayoutMode::Bipartite {
                let ax = center.x - canvas_w * 0.27 * state.zoom;
                let dx = center.x + canvas_w * 0.24 * state.zoom;
                painter.text(
                    Pos2::new(ax, rect.min.y + 14.0),
                    Align2::CENTER_TOP,
                    format!("APPLICATIONS ({})", app_nodes.len()),
                    mono(10.0),
                    p.text_dim,
                );
                painter.text(
                    Pos2::new(dx, rect.min.y + 14.0),
                    Align2::CENTER_TOP,
                    format!("DESTINATIONS ({})", dest_nodes.len()),
                    mono(10.0),
                    p.text_dim,
                );
            }

            let max_edge_rate = edges
                .iter()
                .map(|e| e.ema_rate.max(e.bytes as f64 * 0.01))
                .fold(1.0f64, f64::max);

            // Draw smooth cubic Bezier edges + continuous integrated flow pulses
            for e in &edges {
                let a = &app_nodes[e.app_idx];
                let d = &dest_nodes[e.dest_idx];

                let highlighted = match &state.selection {
                    None => true,
                    Some(GraphSelection::App(ak)) => &a.key == ak,
                    Some(GraphSelection::Dest(dk)) => &d.key == dk,
                    Some(GraphSelection::Edge { app, dest }) => &a.key == app && &d.key == dest,
                };

                let base_col = if e.blocked {
                    p.red
                } else if !e.stale && e.ema_rate > 10_240.0 {
                    p.green
                } else if e.inbound_only {
                    p.amber
                } else if d.is_local {
                    p.cyan
                } else {
                    p.accent
                };
                let mut alpha: u8 = if highlighted {
                    if state.selection.is_some() { 225 } else { 125 }
                } else {
                    22
                };
                if e.stale {
                    alpha = (alpha / 2).max(16);
                }
                let thickness = if state.selection.is_some() && highlighted {
                    (1.8 + ((e.ema_rate / max_edge_rate).sqrt() as f32) * 3.2).clamp(1.6, 5.2)
                } else {
                    (1.1 + ((e.ema_rate / max_edge_rate).sqrt() as f32) * 2.8).clamp(1.0, 4.2)
                };

                let (c1, c2) = bezier_controls(a.pos, d.pos, state.layout, center);
                let steps = 18;
                let mut pts = Vec::with_capacity(steps + 1);
                for s in 0..=steps {
                    let t = s as f32 / steps as f32;
                    pts.push(eval_cubic(a.pos, c1, c2, d.pos, t));
                }

                if e.blocked {
                    // Dashed red curve for blocked flows
                    for chunk in pts.chunks(2) {
                        if chunk.len() == 2 {
                            painter.line_segment(
                                [chunk[0], chunk[1]],
                                Stroke::new(thickness.max(1.5), with_alpha(base_col, alpha)),
                            );
                        }
                    }
                } else {
                    painter.add(egui::Shape::line(
                        pts,
                        Stroke::new(thickness, with_alpha(base_col, alpha)),
                    ));
                    // Smooth continuously-integrated packet pulse dot (never teleports when rate changes)
                    if highlighted && !e.stale {
                        let speed = if e.ema_rate > 100_000.0 {
                            0.55
                        } else if e.ema_rate > 1_024.0 {
                            0.32
                        } else {
                            0.15
                        };
                        let pkey = (a.key.clone(), d.key.clone());
                        let phase = state
                            .edge_phases
                            .entry(pkey)
                            .or_insert_with(|| edge_phase_offset(&a.key, &d.key));
                        *phase = (*phase + frame_dt * speed) % 1.0;
                        let t = if e.inbound_only {
                            1.0 - *phase as f32
                        } else {
                            *phase as f32
                        };
                        let pt = eval_cubic(a.pos, c1, c2, d.pos, t);
                        let dot_r = if e.ema_rate > 10_000.0 { 3.2 } else { 2.1 };
                        painter.circle_filled(pt, dot_r, with_alpha(base_col, 235));
                    }
                }
            }

            // Draw Application Nodes (left / inner)
            for a in &app_nodes {
                let is_sel = matches!(&state.selection, Some(GraphSelection::App(k)) if k == &a.key);
                let col = if a.blocked {
                    p.red
                } else if !a.stale && a.ema_rate > 4_096.0 {
                    p.green
                } else {
                    p.accent
                };
                let stroke_col = if a.stale && !is_sel {
                    with_alpha(col, 130)
                } else {
                    col
                };
                if is_sel || (p.crt_glow && !a.stale) {
                    painter.circle_filled(a.pos, a.radius + 5.0, with_alpha(col, 46));
                }
                painter.circle_filled(a.pos, a.radius, p.card);
                painter.circle_stroke(
                    a.pos,
                    a.radius,
                    Stroke::new(if is_sel { 2.6 } else { 1.8_f32 }, stroke_col),
                );
                painter.circle_filled(a.pos, a.radius * 0.36, stroke_col);

                let lbl_pos = Pos2::new(a.pos.x - a.radius - 7.0, a.pos.y - 6.0);
                painter.text(
                    lbl_pos,
                    Align2::RIGHT_CENTER,
                    &a.name,
                    prop(11.5),
                    if is_sel {
                        col
                    } else if a.stale {
                        p.text_muted
                    } else {
                        p.text
                    },
                );
                let meta = if a.stale {
                    if a.bytes > 0 {
                        format!("{} · idle", format_bytes(a.bytes))
                    } else {
                        "idle".to_string()
                    }
                } else if a.rate > 0.0 {
                    format!("{} · {}c", format_rate(a.rate), a.conns)
                } else if a.bytes > 0 {
                    format!("{} · {}c", format_bytes(a.bytes), a.conns)
                } else {
                    format!("{} conn", a.conns)
                };
                painter.text(
                    Pos2::new(a.pos.x - a.radius - 7.0, a.pos.y + 7.0),
                    Align2::RIGHT_CENTER,
                    meta,
                    mono(9.5),
                    if a.stale { p.text_dim } else { p.text_muted },
                );
            }

            // Draw Destination Nodes (right / outer)
            for d in &dest_nodes {
                let is_sel =
                    matches!(&state.selection, Some(GraphSelection::Dest(k)) if k == &d.key);
                let col = if d.blocked {
                    p.red
                } else if d.is_local {
                    p.cyan
                } else {
                    p.purple
                };
                let stroke_col = if d.stale && !is_sel {
                    with_alpha(col, 130)
                } else {
                    col
                };
                if is_sel || (p.crt_glow && !d.stale) {
                    painter.circle_filled(d.pos, d.radius + 4.5, with_alpha(col, 44));
                }
                painter.circle_filled(d.pos, d.radius, p.card);
                painter.circle_stroke(
                    d.pos,
                    d.radius,
                    Stroke::new(if is_sel { 2.5 } else { 1.6_f32 }, stroke_col),
                );

                let align = if state.layout == GraphLayoutMode::Radial && d.pos.x < center.x {
                    Align2::RIGHT_CENTER
                } else {
                    Align2::LEFT_CENTER
                };
                let dx = if align == Align2::LEFT_CENTER {
                    d.pos.x + d.radius + 7.0
                } else {
                    d.pos.x - d.radius - 7.0
                };
                let short_lbl = truncate_str(&d.label, 30);
                painter.text(
                    Pos2::new(dx, d.pos.y - 5.0),
                    align,
                    short_lbl,
                    mono(10.5),
                    if is_sel {
                        col
                    } else if d.stale {
                        p.text_muted
                    } else {
                        p.text
                    },
                );
                let sub_txt = if d.stale {
                    format!("{} · idle", truncate_str(&d.sub, 27))
                } else {
                    truncate_str(&d.sub, 34)
                };
                painter.text(
                    Pos2::new(dx, d.pos.y + 7.0),
                    align,
                    sub_txt,
                    prop(9.5),
                    if d.stale { p.text_dim } else { p.text_muted },
                );
            }
        }

        // Bottom-left mini legend (monospace font guarantees dot glyphs)
        let legend = if state.pin_layout {
            "Order pinned · Drag nodes or pan · Scroll zoom · Click node/edge   |   ● Active   ● LAN   ● External   -- Blocked"
        } else {
            "Drag nodes or pan · Scroll zoom · Click node/edge to inspect & block   |   ● Active   ● LAN   ● External   -- Blocked"
        };
        painter.text(
            Pos2::new(rect.min.x + 12.0, rect.max.y - 10.0),
            Align2::LEFT_BOTTOM,
            legend,
            mono(9.5),
            p.text_dim,
        );

        // Right-hand Inspector drawer when a node or edge is selected
        if let Some(sel) = state.selection.clone() {
            ui.add_space(6.0);
            let mut close_inspector = false;
            let mut resort_inspector = false;
            let mut toggle_pin_inspector = false;
            let panel_resp = ui.vertical(|ui| {
                ui.set_width(inspector_w);
                p.card_frame().show(ui, |ui| {
                    ui.set_min_height(canvas_h - 24.0);
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new("INSPECTOR")
                                .font(mono(11.0))
                                .strong()
                                .color(p.accent),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("×").clicked() {
                                close_inspector = true;
                            }
                        });
                    });
                    ui.separator();

                    egui::ScrollArea::vertical()
                        .max_height(canvas_h - 68.0)
                        .show(ui, |ui| match sel {
                            GraphSelection::App(ref ak) => {
                                if let Some(node) = app_nodes.iter().find(|n| &n.key == ak) {
                                    ui.label(egui::RichText::new(&node.name).size(15.0).strong());
                                    if !node.exe_path.is_empty() {
                                        ui.label(
                                            egui::RichText::new(&node.exe_path)
                                                .font(mono(9.5))
                                                .color(p.text_muted),
                                        );
                                    }
                                    ui.add_space(6.0);
                                    ui.horizontal_wrapped(|ui| {
                                        if node.stale {
                                            badge_pill(ui, "idle", p.text_dim);
                                        } else {
                                            badge_pill(
                                                ui,
                                                &format!("{} conns", node.conns),
                                                p.accent,
                                            );
                                        }
                                        badge_pill(ui, &format_rate(node.rate), p.green);
                                        badge_pill(ui, &format_bytes(node.bytes), p.cyan);
                                    });
                                    ui.add_space(8.0);
                                    ui.label(
                                        egui::RichText::new("Block Entire App:")
                                            .size(11.0)
                                            .color(p.text_muted),
                                    );
                                    let target_path = if node.exe_path.is_empty() {
                                        node.name.clone()
                                    } else {
                                        node.exe_path.clone()
                                    };
                                    quick_block_row(
                                        ui,
                                        p,
                                        hub,
                                        &target_path,
                                        &node.name,
                                        None,
                                        kill_existing,
                                    );
                                    ui.separator();

                                    let dest_cnt = state.inspector_dests.len();
                                    let pending_new = if state.inspector_hovered {
                                        state.inspector_dests.pending_live_count()
                                    } else {
                                        0
                                    };
                                    ui.horizontal(|ui| {
                                        let hdr = if pending_new > 0 {
                                            format!("Connected Destinations ({dest_cnt}, +{pending_new})")
                                        } else {
                                            format!("Connected Destinations ({dest_cnt})")
                                        };
                                        ui.label(egui::RichText::new(hdr).size(11.5).strong());
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                if ui
                                                    .small_button("Sort")
                                                    .on_hover_text(
                                                        "Re-sort now and remove idle entries",
                                                    )
                                                    .clicked()
                                                {
                                                    resort_inspector = true;
                                                }
                                                let pin_lbl = if state.inspector_pin_order {
                                                    "Pinned"
                                                } else {
                                                    "Pin"
                                                };
                                                if ui
                                                    .selectable_label(
                                                        state.inspector_pin_order,
                                                        egui::RichText::new(pin_lbl).size(10.0),
                                                    )
                                                    .on_hover_text(
                                                        "Lock destination order (new ones append at bottom)",
                                                    )
                                                    .clicked()
                                                {
                                                    toggle_pin_inspector = true;
                                                }
                                            },
                                        );
                                    });
                                    // Always render single fixed-height status line so hover never shifts cards down.
                                    let status_txt = if state.inspector_hovered {
                                        "Order paused while hovering"
                                    } else if state.inspector_pin_order {
                                        "Order pinned · new entries append below"
                                    } else {
                                        "Auto-sorted · hover to pause · idle clears in 10s"
                                    };
                                    ui.label(
                                        egui::RichText::new(status_txt)
                                            .font(mono(9.0))
                                            .color(p.text_dim),
                                    );

                                    if state.inspector_dests.is_empty() {
                                        ui.add_space(6.0);
                                        ui.label(
                                            egui::RichText::new("No active destinations match filter.")
                                                .size(10.5)
                                                .color(p.text_muted),
                                        );
                                    }

                                    for entry in state.inspector_dests.ordered_entries() {
                                        let dm = &entry.data;
                                        ui.push_id(&entry.key, |ui| {
                                            ui.add_space(4.0);
                                            let border_col = if entry.stale {
                                                with_alpha(p.border, 150)
                                            } else {
                                                p.border
                                            };
                                            egui::Frame::none()
                                                .fill(p.card_alt)
                                                .stroke(Stroke::new(1.0_f32, border_col))
                                                .rounding(Rounding::same(5.0))
                                                .inner_margin(6.0)
                                                .show(ui, |ui| {
                                                    ui.set_width(ui.available_width());
                                                    let title_col = if dm.blocked {
                                                        p.red
                                                    } else if entry.stale {
                                                        p.text_muted
                                                    } else {
                                                        p.text
                                                    };
                                                    ui.add(
                                                        egui::Label::new(
                                                            egui::RichText::new(truncate_str(
                                                                &dm.label, 30,
                                                            ))
                                                            .font(mono(10.5))
                                                            .color(title_col),
                                                        )
                                                        .truncate(),
                                                    )
                                                    .on_hover_text(format!(
                                                        "{}\nIP: {}\nProvider: {}",
                                                        dm.label, dm.sample_ip, dm.provider
                                                    ));
                                                    let meta_str = if entry.stale {
                                                        format!(
                                                            "{} · {} · idle",
                                                            dm.sample_ip,
                                                            format_bytes(entry.bytes),
                                                        )
                                                    } else {
                                                        format!(
                                                            "{} · {} · {}",
                                                            dm.sample_ip,
                                                            format_bytes(entry.bytes),
                                                            dm.rtt
                                                                .map(|r| format!("{r:.0}ms"))
                                                                .unwrap_or_else(|| "—".into())
                                                        )
                                                    };
                                                    ui.add(
                                                        egui::Label::new(
                                                            egui::RichText::new(meta_str)
                                                                .font(mono(9.5))
                                                                .color(if entry.stale {
                                                                    p.text_dim
                                                                } else {
                                                                    p.text_muted
                                                                }),
                                                        )
                                                        .truncate(),
                                                    );
                                                    quick_block_row(
                                                        ui,
                                                        p,
                                                        hub,
                                                        &target_path,
                                                        &node.name,
                                                        Some(&dm.sample_ip),
                                                        kill_existing,
                                                    );
                                                });
                                        });
                                    }
                                } else {
                                    ui.label(
                                        egui::RichText::new("Selected app no longer matches filter.")
                                            .size(11.0)
                                            .color(p.text_muted),
                                    );
                                }
                            }
                            GraphSelection::Dest(ref dk) => {
                                if let Some(dn) = dest_nodes.iter().find(|n| &n.key == dk) {
                                    ui.label(egui::RichText::new(&dn.label).font(mono(13.0)).strong());
                                    ui.label(
                                        egui::RichText::new(&dn.sub)
                                            .size(11.0)
                                            .color(p.text_muted),
                                    );
                                    ui.add_space(6.0);
                                    ui.horizontal_wrapped(|ui| {
                                        badge_pill(ui, &dn.provider, p.purple);
                                        if dn.stale {
                                            badge_pill(ui, "idle", p.text_dim);
                                        } else {
                                            badge_pill(ui, &format!("{} conns", dn.conns), p.accent);
                                        }
                                        badge_pill(ui, &format_rate(dn.rate), p.green);
                                        badge_pill(ui, &format_bytes(dn.bytes), p.cyan);
                                    });
                                    if state.grouping == GraphGrouping::ByIpDomain {
                                        ui.add_space(8.0);
                                        ui.label(
                                            egui::RichText::new("Block IP Globally (All Apps):")
                                                .size(11.0)
                                                .color(p.text_muted),
                                        );
                                        quick_block_row(
                                            ui,
                                            p,
                                            hub,
                                            "*",
                                            "*",
                                            Some(&dn.sample_ip),
                                            kill_existing,
                                        );
                                    }
                                    ui.separator();

                                    let app_cnt = state.inspector_apps.len();
                                    let pending_new = if state.inspector_hovered {
                                        state.inspector_apps.pending_live_count()
                                    } else {
                                        0
                                    };
                                    ui.horizontal(|ui| {
                                        let hdr = if pending_new > 0 {
                                            format!("Connected Apps ({app_cnt}, +{pending_new})")
                                        } else {
                                            format!("Connected Apps ({app_cnt})")
                                        };
                                        ui.label(egui::RichText::new(hdr).size(11.5).strong());
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                if ui
                                                    .small_button("Sort")
                                                    .on_hover_text(
                                                        "Re-sort now and remove idle entries",
                                                    )
                                                    .clicked()
                                                {
                                                    resort_inspector = true;
                                                }
                                                let pin_lbl = if state.inspector_pin_order {
                                                    "Pinned"
                                                } else {
                                                    "Pin"
                                                };
                                                if ui
                                                    .selectable_label(
                                                        state.inspector_pin_order,
                                                        egui::RichText::new(pin_lbl).size(10.0),
                                                    )
                                                    .on_hover_text(
                                                        "Lock list order (new apps append at bottom)",
                                                    )
                                                    .clicked()
                                                {
                                                    toggle_pin_inspector = true;
                                                }
                                            },
                                        );
                                    });
                                    let status_txt = if state.inspector_hovered {
                                        "Order paused while hovering"
                                    } else if state.inspector_pin_order {
                                        "Order pinned · new entries append below"
                                    } else {
                                        "Auto-sorted · hover to pause · idle clears in 10s"
                                    };
                                    ui.label(
                                        egui::RichText::new(status_txt)
                                            .font(mono(9.0))
                                            .color(p.text_dim),
                                    );

                                    for entry in state.inspector_apps.ordered_entries() {
                                        let am = &entry.data;
                                        let apath = if am.exe_path.is_empty() {
                                            am.name.clone()
                                        } else {
                                            am.exe_path.clone()
                                        };
                                        ui.push_id(&entry.key, |ui| {
                                            ui.add_space(4.0);
                                            let border_col = if entry.stale {
                                                with_alpha(p.border, 150)
                                            } else {
                                                p.border
                                            };
                                            egui::Frame::none()
                                                .fill(p.card_alt)
                                                .stroke(Stroke::new(1.0_f32, border_col))
                                                .rounding(Rounding::same(5.0))
                                                .inner_margin(6.0)
                                                .show(ui, |ui| {
                                                    ui.set_width(ui.available_width());
                                                    let title_col = if am.blocked {
                                                        p.red
                                                    } else if entry.stale {
                                                        p.text_muted
                                                    } else {
                                                        p.text
                                                    };
                                                    ui.add(
                                                        egui::Label::new(
                                                            egui::RichText::new(&am.name)
                                                                .strong()
                                                                .color(title_col),
                                                        )
                                                        .truncate(),
                                                    );
                                                    let ports_str = am
                                                        .ports
                                                        .iter()
                                                        .map(u16::to_string)
                                                        .collect::<Vec<_>>()
                                                        .join(", ");
                                                    let meta_str = if entry.stale {
                                                        format!(
                                                            "Ports: {ports_str} · {} · idle",
                                                            format_bytes(entry.bytes)
                                                        )
                                                    } else {
                                                        format!(
                                                            "Ports: {ports_str} · {}",
                                                            format_bytes(entry.bytes)
                                                        )
                                                    };
                                                    ui.add(
                                                        egui::Label::new(
                                                            egui::RichText::new(meta_str)
                                                                .font(mono(9.5))
                                                                .color(if entry.stale {
                                                                    p.text_dim
                                                                } else {
                                                                    p.text_muted
                                                                }),
                                                        )
                                                        .truncate(),
                                                    );
                                                    quick_block_row(
                                                        ui,
                                                        p,
                                                        hub,
                                                        &apath,
                                                        &am.name,
                                                        Some(&am.sample_ip),
                                                        kill_existing,
                                                    );
                                                });
                                        });
                                    }
                                } else {
                                    ui.label(
                                        egui::RichText::new(
                                            "Selected destination no longer matches filter.",
                                        )
                                        .size(11.0)
                                        .color(p.text_muted),
                                    );
                                }
                            }
                            GraphSelection::Edge { ref app, ref dest } => {
                                if let Some(ce) =
                                    state.cached_edges.get(&(app.clone(), dest.clone()))
                                {
                                    let an = app_nodes.iter().find(|n| &n.key == app);
                                    let dn = dest_nodes.iter().find(|n| &n.key == dest);
                                    let app_name = an
                                        .map(|n| n.name.clone())
                                        .unwrap_or_else(|| app.clone());
                                    let app_exe = an
                                        .map(|n| n.exe_path.clone())
                                        .unwrap_or_default();
                                    let dest_label = dn
                                        .map(|n| n.label.clone())
                                        .unwrap_or_else(|| ce.sample_ip.clone());
                                    let dest_provider = dn
                                        .map(|n| n.provider.clone())
                                        .unwrap_or_default();

                                    ui.label(
                                        egui::RichText::new(format!("{app_name}  ->  {dest_label}"))
                                            .strong()
                                            .size(13.0)
                                            .color(if ce.blocked { p.red } else { p.text }),
                                    );
                                    ui.label(
                                        egui::RichText::new(format!(
                                            "IP: {}  |  Provider: {}",
                                            ce.sample_ip, dest_provider
                                        ))
                                        .font(mono(10.0))
                                        .color(p.text_muted),
                                    );
                                    ui.add_space(6.0);
                                    ui.horizontal_wrapped(|ui| {
                                        if ce.stale {
                                            badge_pill(ui, "idle", p.text_dim);
                                        } else {
                                            badge_pill(ui, &format!("{} conns", ce.conns), p.accent);
                                        }
                                        badge_pill(ui, &format_rate(ce.rate), p.green);
                                        if let Some(rtt) = ce.rtt {
                                            badge_pill(ui, &format!("{rtt:.0} ms RTT"), p.amber);
                                        }
                                    });
                                    ui.add_space(10.0);
                                    let apath = if app_exe.is_empty() {
                                        app_name.clone()
                                    } else {
                                        app_exe
                                    };
                                    ui.label(
                                        egui::RichText::new("Block this App -> IP:")
                                            .size(11.5)
                                            .strong(),
                                    );
                                    quick_block_row(
                                        ui,
                                        p,
                                        hub,
                                        &apath,
                                        &app_name,
                                        Some(&ce.sample_ip),
                                        kill_existing,
                                    );
                                    ui.add_space(6.0);
                                    if ui.button("Custom Rule Dialog...").clicked() {
                                        open_rule_req = Some(OpenRuleRequest {
                                            process_path: apath,
                                            process_name: app_name,
                                            remote_ip: Some(ce.sample_ip.clone()),
                                            remote_domain: (dest_label != ce.sample_ip
                                                && !dest.starts_with("prov:"))
                                            .then_some(dest_label),
                                            remote_port: ce.ports.first().copied(),
                                        });
                                    }
                                } else {
                                    ui.label(
                                        egui::RichText::new(
                                            "Selected edge no longer matches filter.",
                                        )
                                        .size(11.0)
                                        .color(p.text_muted),
                                    );
                                }
                            }
                        });
                });
            });
            state.inspector_hovered = ui.rect_contains_pointer(panel_resp.response.rect);
            if close_inspector {
                state.selection = None;
                state.inspector_hovered = false;
            }
            if toggle_pin_inspector {
                state.inspector_pin_order = !state.inspector_pin_order;
            }
            if resort_inspector {
                state.force_resort_inspector = true;
            }
        } else {
            state.inspector_hovered = false;
        }
    });

    open_rule_req
}

fn render_bandwidth_charts(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    graph_style: &mut GraphStyle,
    time_axis: &mut TimeAxisMode,
) -> bool {
    let mut style_changed = false;
    egui::ScrollArea::vertical().show(ui, |ui| {
        p.card_frame().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("Top Applications Bandwidth Timeline (Live)")
                        .strong()
                        .size(13.5),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if graph_style_picker(
                        ui,
                        "traffic_graph_style_cb",
                        graph_style,
                        GraphStyle::TmogOscilloscope,
                        104.0,
                    ) {
                        style_changed = true;
                    }
                    if time_axis_toggle(ui, time_axis) {
                        style_changed = true;
                    }
                    ui.label(
                        egui::RichText::new("Axis / Style:")
                            .size(10.0)
                            .color(p.text_dim),
                    );
                });
            });
            ui.add_space(4.0);
            if snap.top_app_log.is_empty() {
                ui.label(
                    egui::RichText::new(
                        "Waiting for per-app socket byte telemetry (run elevated for full ETW/EStats TCP+UDP rates).",
                    )
                    .color(p.text_muted),
                );
            } else {
                oscilloscope_multi_log(
                    ui,
                    p,
                    230.0,
                    &snap.top_app_log,
                    |v| format_rate(v as f64),
                    *graph_style,
                    *time_axis,
                );
            }
        });

        ui.add_space(10.0);

        ui.columns(2, |cols| {
            // Provider breakdown
            cols[0].group(|ui| {
                ui.label(egui::RichText::new("Connections by Provider / ASN").strong());
                ui.add_space(4.0);
                let mut prov_map: BTreeMap<&str, (usize, u64)> = BTreeMap::new();
                for c in &snap.connections {
                    if c.active && !c.state.is_listening() && c.remote_port != 0 {
                        let e = prov_map.entry(c.provider.as_str()).or_default();
                        e.0 += 1;
                        e.1 = e.1.saturating_add(c.bytes_sent.saturating_add(c.bytes_recv));
                    }
                }
                let mut list: Vec<(&str, usize, u64)> =
                    prov_map.into_iter().map(|(k, (c, b))| (k, c, b)).collect();
                list.sort_by(|a, b| {
                    b.1.cmp(&a.1)
                        .then_with(|| b.2.cmp(&a.2))
                        .then_with(|| a.0.cmp(b.0))
                });
                let max_c = list.first().map(|x| x.1).unwrap_or(1).max(1) as f32;
                for (i, (prov, cnt, bytes)) in list.into_iter().take(12).enumerate() {
                    ui.horizontal(|ui| {
                        ui.set_min_height(20.0);
                        ui.add_sized(
                            [135.0, 18.0],
                            egui::Label::new(egui::RichText::new(prov).size(11.5)).truncate(),
                        );
                        crate::ui::charts::segmented_bar(
                            ui,
                            p,
                            16.0,
                            cnt as f32 / max_c,
                            with_alpha(p.series_color(i), 170),
                            &format!("{cnt} conn"),
                            &format_bytes(bytes),
                        );
                    });
                }
            });

            // Protocol & Encryption breakdown
            cols[1].group(|ui| {
                ui.label(egui::RichText::new("Active Protocols & Encryption").strong());
                ui.add_space(4.0);
                let mut enc_map: BTreeMap<String, usize> = BTreeMap::new();
                let mut v4 = 0usize;
                let mut v6 = 0usize;
                for c in &snap.connections {
                    if c.active && !c.state.is_listening() && c.remote_port != 0 {
                        *enc_map.entry(c.encryption.to_string()).or_default() += 1;
                        if c.ip_version == 6 {
                            v6 += 1;
                        } else {
                            v4 += 1;
                        }
                    }
                }
                let total_ip = (v4 + v6).max(1) as f32;
                crate::ui::charts::segmented_bar(
                    ui,
                    p,
                    18.0,
                    v4 as f32 / total_ip,
                    with_alpha(p.accent, 185),
                    &format!("IPv4: {v4}"),
                    &format!("IPv6: {v6}"),
                );
                ui.add_space(8.0);
                let mut elist: Vec<(String, usize)> = enc_map.into_iter().collect();
                elist.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                let emax = elist.first().map(|x| x.1).unwrap_or(1).max(1) as f32;
                for (i, (label, cnt)) in elist.into_iter().enumerate() {
                    ui.horizontal(|ui| {
                        ui.add_sized(
                            [105.0, 18.0],
                            egui::Label::new(egui::RichText::new(label).font(mono(10.5))).truncate(),
                        );
                        crate::ui::charts::segmented_bar(
                            ui,
                            p,
                            15.0,
                            cnt as f32 / emax,
                            with_alpha(p.series_color(i + 1), 170),
                            &format!("{cnt}"),
                            "",
                        );
                    });
                }
            });
        });
    });
    style_changed
}

/// Reusable 1-click Permanent & Temporary Block button strip!
pub fn quick_block_row(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    hub: &TelemetryHub,
    process_path: &str,
    process_name: &str,
    remote_ip: Option<&str>,
    kill_existing: bool,
) {
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        let mk_and_send = |ttl: Option<u64>| {
            let id = hub.next_rule_id();
            let rule = if let Some(ip) = remote_ip {
                AccessRule::new_app_ip(
                    id,
                    process_path,
                    process_name,
                    ip,
                    RuleAction::Block,
                    RuleDirection::Both,
                    ttl,
                )
            } else {
                let mut r = AccessRule::new(id, process_path, RuleAction::Block);
                r.process_name = process_name.to_string();
                if let Some(secs) = ttl {
                    r.temporary = true;
                    r.ttl_seconds = secs;
                    r.expires_at = Some(
                        crate::types::current_timestamp_ms()
                            .saturating_add(secs.saturating_mul(1000)),
                    );
                }
                r
            };
            hub.send(HubCommand::UpsertRule {
                rule,
                kill_existing,
            });
        };

        let perm_fill = if p.is_light {
            p.red
        } else {
            Color32::from_rgb(184, 34, 48)
        };
        if ui
            .add(
                egui::Button::new(
                    egui::RichText::new("Perm")
                        .size(10.0)
                        .color(Color32::WHITE)
                        .strong(),
                )
                .fill(perm_fill)
                .min_size(Vec2::new(38.0, 20.0)),
            )
            .on_hover_text("Block permanently (survives reboot via WFP / saved config)")
            .clicked()
        {
            mk_and_send(None);
        }
        let tmp_a = if p.is_light { 22 } else { 28 };
        let tmp_bg = crate::ui::theme::blend_over(with_alpha(p.amber, tmp_a), p.card_alt);
        let tmp_fg = crate::ui::theme::ensure_contrast(p.amber, tmp_bg, 4.8);
        for (lbl, secs) in [("5m", 300u64), ("15m", 900), ("1h", 3600)] {
            if ui
                .add(
                    egui::Button::new(egui::RichText::new(lbl).size(10.0).color(tmp_fg))
                        .fill(tmp_bg)
                        .stroke(Stroke::new(
                            1.0_f32,
                            crate::ui::theme::blend_over(with_alpha(tmp_fg, 120), p.card_alt),
                        ))
                        .min_size(Vec2::new(28.0, 20.0)),
                )
                .on_hover_text(format!("Temporarily block for {lbl} (auto-unblocks)"))
                .clicked()
            {
                mk_and_send(Some(secs));
            }
        }
    });
}

fn bezier_controls(a: Pos2, b: Pos2, mode: GraphLayoutMode, center: Pos2) -> (Pos2, Pos2) {
    match mode {
        GraphLayoutMode::Bipartite => {
            let dx = (b.x - a.x) * 0.45;
            (Pos2::new(a.x + dx, a.y), Pos2::new(b.x - dx, b.y))
        }
        GraphLayoutMode::Radial => {
            let c1 = a.lerp(center, -0.18);
            let c2 = b.lerp(center, 0.25);
            (c1, c2)
        }
    }
}

fn eval_cubic(p0: Pos2, p1: Pos2, p2: Pos2, p3: Pos2, t: f32) -> Pos2 {
    let u = 1.0 - t;
    let tt = t * t;
    let uu = u * u;
    let uuu = uu * u;
    let ttt = tt * t;
    Pos2::new(
        uuu * p0.x + 3.0 * uu * t * p1.x + 3.0 * u * tt * p2.x + ttt * p3.x,
        uuu * p0.y + 3.0 * uu * t * p1.y + 3.0 * u * tt * p2.y + ttt * p3.y,
    )
}

fn hit_test_node(pos: Pos2, apps: &[AppNode], dests: &[DestNode]) -> Option<String> {
    hit_test_node_padded(pos, apps, dests, 6.0)
}

fn hit_test_node_padded(
    pos: Pos2,
    apps: &[AppNode],
    dests: &[DestNode],
    pad: f32,
) -> Option<String> {
    for a in apps {
        if pos.distance(a.pos) <= a.radius + pad {
            return Some(format!("a:{}", a.key));
        }
    }
    for d in dests {
        if pos.distance(d.pos) <= d.radius + pad {
            return Some(format!("d:{}", d.key));
        }
    }
    None
}

fn hit_test_edge<'a>(
    pos: Pos2,
    edges: &'a [GraphEdge],
    apps: &[AppNode],
    dests: &[DestNode],
) -> Option<&'a GraphEdge> {
    let mut best: Option<(f32, &'a GraphEdge)> = None;
    for e in edges {
        let a = apps[e.app_idx].pos;
        let b = dests[e.dest_idx].pos;
        let d = dist_to_segment(pos, a, b);
        if d < 9.0 && best.map(|(bd, _)| d < bd).unwrap_or(true) {
            best = Some((d, e));
        }
    }
    best.map(|(_, e)| e)
}

fn dist_to_segment(p: Pos2, a: Pos2, b: Pos2) -> f32 {
    let ab = b - a;
    let len2 = ab.length_sq();
    if len2 < 0.001 {
        return p.distance(a);
    }
    let t = ((p - a).dot(ab) / len2).clamp(0.0, 1.0);
    p.distance(a + ab * t)
}

fn truncate_str(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{LiveConnection, SocketState};
    use crate::types::EncryptionType;

    fn mk_sample(key: &str, rate: f64, bytes: u64, conns: usize) -> RankSample<u64> {
        RankSample {
            key: key.to_string(),
            rate,
            bytes,
            conns,
            data: bytes,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn mk_conn(
        key: &str,
        app: &str,
        ip: &str,
        port: u16,
        domain: Option<&str>,
        provider: &str,
        rate: f64,
        bytes: u64,
    ) -> LiveConnection {
        LiveConnection {
            key: key.to_string(),
            pid: 1234,
            process_name: app.to_string(),
            process_path: format!("C:\\Apps\\{app}"),
            protocol: ProtocolType::Tcp,
            ip_version: 4,
            local_ip: "192.168.1.10".to_string(),
            local_port: 50000 + port,
            remote_ip: ip.to_string(),
            remote_port: port,
            remote_domain: domain.map(String::from),
            provider: provider.to_string(),
            is_local: false,
            state: SocketState::Established,
            direction: Direction::Outbound,
            bytes_sent: bytes / 2,
            bytes_recv: bytes - bytes / 2,
            tx_rate_bps: rate / 2.0,
            rx_rate_bps: rate - rate / 2.0,
            rtt_ms: Some(18.0),
            encryption: EncryptionType::Tls,
            has_byte_telemetry: true,
            matched_rule_id: None,
            matched_rule_action: None,
            service_name: None,
            dns_tag: None,
            seen_count: 1,
            remote_aliases: Vec::new(),
            first_seen_ms: 1,
            last_seen_ms: 1,
            active: true,
        }
    }

    #[test]
    fn tied_items_are_strictly_deterministic_across_input_orders() {
        let pol = inspector_policy();
        let keys_fwd = ["1.1.1.1", "8.8.8.8", "9.9.9.9", "4.2.2.1", "208.67.222.222"];
        let keys_rev = ["208.67.222.222", "4.2.2.1", "9.9.9.9", "8.8.8.8", "1.1.1.1"];

        let mut a = StableSlotOrder::default();
        let mut b = StableSlotOrder::default();
        a.update(
            0.0,
            pol,
            keys_fwd.iter().map(|k| mk_sample(k, 0.0, 0, 1)).collect(),
            &[],
            false,
            false,
        );
        b.update(
            0.0,
            pol,
            keys_rev.iter().map(|k| mk_sample(k, 0.0, 0, 1)).collect(),
            &[],
            false,
            false,
        );
        assert_eq!(a.ordered_keys(), b.ordered_keys());
        assert_eq!(
            a.ordered_keys(),
            &["1.1.1.1", "208.67.222.222", "4.2.2.1", "8.8.8.8", "9.9.9.9"]
        );

        // Repeated ticks with reversed inputs keep exact same slots.
        for tick in 1..=25 {
            let input = if tick % 2 == 0 { &keys_fwd } else { &keys_rev };
            a.update(
                tick as f64,
                pol,
                input.iter().map(|k| mk_sample(k, 0.0, 0, 1)).collect(),
                &[],
                false,
                false,
            );
            assert_eq!(a.ordered_keys(), b.ordered_keys());
        }
    }

    #[test]
    fn small_bursty_rate_jitter_does_not_swap_slots() {
        let pol = canvas_policy(10);
        let mut st = StableSlotOrder::default();
        st.update(
            0.0,
            pol,
            vec![
                mk_sample("a", 2000.0, 10_000, 1),
                mk_sample("b", 1800.0, 10_000, 1),
                mk_sample("c", 500.0, 5_000, 1),
            ],
            &[],
            false,
            false,
        );
        assert_eq!(st.ordered_keys(), &["a", "b", "c"]);

        // Simulate 30 seconds of noisy keepalives alternating who leads slightly.
        for t in 1..=30 {
            let (ra, rb, rc) = if t % 2 == 0 {
                (200.0, 2200.0, 1500.0)
            } else {
                (2100.0, 300.0, 1800.0)
            };
            st.update(
                t as f64,
                pol,
                vec![
                    mk_sample("a", ra, 10_000, 1),
                    mk_sample("b", rb, 10_000, 1),
                    mk_sample("c", rc, 5_000, 1),
                ],
                &[],
                false,
                false,
            );
            assert_eq!(
                st.ordered_keys(),
                &["a", "b", "c"],
                "unexpected slot swap at t={t}"
            );
        }
    }

    #[test]
    fn sustained_large_surge_promotes_only_after_cooldown_and_hysteresis() {
        let pol = canvas_policy(10);
        let mut st = StableSlotOrder::default();
        st.update(
            0.0,
            pol,
            vec![
                mk_sample("slow", 5_000.0, 50_000, 1),
                mk_sample("surging", 1_000.0, 10_000, 1),
            ],
            &[],
            false,
            false,
        );
        assert_eq!(st.ordered_keys(), &["slow", "surging"]);

        // Massive surge starts at t=1..7 -> still inside 8s reorder cooldown, stays put.
        for t in 1..=7 {
            st.update(
                t as f64,
                pol,
                vec![
                    mk_sample("slow", 1_000.0, 50_000, 1),
                    mk_sample("surging", 200_000.0, 500_000, 2),
                ],
                &[],
                false,
                false,
            );
            assert_eq!(st.ordered_keys(), &["slow", "surging"]);
        }

        // At t=8 (cooldown elapsed) -> surging cleanly moves to slot #0.
        st.update(
            8.0,
            pol,
            vec![
                mk_sample("slow", 1_000.0, 50_000, 1),
                mk_sample("surging", 200_000.0, 700_000, 2),
            ],
            &[],
            false,
            false,
        );
        assert_eq!(st.ordered_keys(), &["surging", "slow"]);
    }

    #[test]
    fn linger_keeps_briefly_closed_item_and_reuses_expired_slot_in_place() {
        let pol = canvas_policy(3);
        let mut st = StableSlotOrder::default();
        st.update(
            0.0,
            pol,
            vec![
                mk_sample("ip0", 10_000.0, 0, 1),
                mk_sample("ip1", 5_000.0, 0, 1),
                mk_sample("ip2", 1_000.0, 0, 1),
            ],
            &[],
            false,
            false,
        );
        assert_eq!(st.ordered_keys(), &["ip0", "ip1", "ip2"]);

        // ip1 drops out at t=1, stays lingering until t=6 (6s linger window).
        st.update(
            3.0,
            pol,
            vec![
                mk_sample("ip0", 10_000.0, 0, 1),
                mk_sample("ip2", 1_000.0, 0, 1),
            ],
            &[],
            false,
            false,
        );
        assert_eq!(st.ordered_keys(), &["ip0", "ip1", "ip2"]);
        assert!(st.get("ip1").unwrap().stale);
        assert_eq!(st.get("ip1").unwrap().conns, 0);

        // At t=6.5, ip1 expires AND ip_new arrives -> ip_new takes slot #1 IN-PLACE,
        // leaving ip0 (#0) and ip2 (#2) completely stationary!
        st.update(
            6.5,
            pol,
            vec![
                mk_sample("ip0", 10_000.0, 0, 1),
                mk_sample("ip2", 1_000.0, 0, 1),
                mk_sample("ip_new", 500.0, 0, 1),
            ],
            &[],
            false,
            false,
        );
        assert_eq!(st.ordered_keys(), &["ip0", "ip_new", "ip2"]);
    }

    #[test]
    fn hover_freeze_locks_membership_and_order_while_updating_metrics_in_place() {
        let pol = inspector_policy();
        let mut st = StableSlotOrder::default();
        st.update(
            0.0,
            pol,
            vec![
                mk_sample("d1", 5_000.0, 100, 1),
                mk_sample("d2", 1_000.0, 200, 1),
            ],
            &[],
            false,
            false,
        );

        // Hover starts: d1 drops past linger, d2 bytes increase & surges, d3 is brand new.
        st.update(
            20.0,
            pol,
            vec![
                mk_sample("d2", 500_000.0, 9999, 3),
                mk_sample("d3", 900_000.0, 8888, 2),
            ],
            &[],
            true,
            true,
        );
        // Exact same slots locked while hovering!
        assert_eq!(st.ordered_keys(), &["d1", "d2"]);
        // Metrics updated quietly in-place.
        assert_eq!(st.get("d2").unwrap().bytes, 9999);
        assert!(st.get("d1").unwrap().stale);
        assert_eq!(st.pending_live_count(), 1);

        // Unhover with pin enabled (freeze_order = true): expired d1 reused in-place by d3,
        // d2 stays right in slot #1 without jumping.
        st.update(
            21.0,
            pol,
            vec![
                mk_sample("d2", 500_000.0, 10_500, 3),
                mk_sample("d3", 900_000.0, 9_500, 2),
            ],
            &[],
            false,
            true,
        );
        assert_eq!(st.ordered_keys(), &["d3", "d2"]);
        assert_eq!(st.pending_live_count(), 0);
    }

    #[test]
    fn pinned_key_is_never_evicted_and_force_resort_prunes_unpinned_stale() {
        let pol = canvas_policy(2);
        let mut st = StableSlotOrder::default();
        st.update(
            0.0,
            pol,
            vec![
                mk_sample("selected", 100.0, 10, 1),
                mk_sample("other", 50.0, 10, 1),
            ],
            &["selected"],
            false,
            false,
        );
        // Both go silent; selected vanishes well past linger, newcomer blasts traffic.
        st.update(
            15.0,
            pol,
            vec![
                mk_sample("heavy1", 500_000.0, 1_000_000, 4),
                mk_sample("heavy2", 400_000.0, 900_000, 4),
            ],
            &["selected"],
            false,
            false,
        );
        assert!(st.contains_visible("selected"));
        assert!(st.contains_visible("heavy1"));

        // Manual resort keeps selected if pinned, drops unpinned stale entries.
        st.force_resort(16.0, pol, &["selected"]);
        assert_eq!(st.ordered_keys(), &["heavy1", "selected"]);
        // Without pin, stale selected is pruned immediately.
        st.force_resort(17.0, pol, &[]);
        assert_eq!(st.ordered_keys(), &["heavy1", "heavy2"]);
    }

    #[test]
    fn aggregate_filtered_connections_is_order_independent() {
        let c1 = mk_conn("k1", "Chrome", "104.16.1.1", 443, None, "Cloudflare", 100.0, 500);
        let c2 = mk_conn(
            "k2",
            "Chrome",
            "104.16.1.1",
            80,
            Some("cdn.example.com"),
            "Cloudflare",
            50.0,
            200,
        );
        let c3 = mk_conn("k3", "Chrome", "104.16.2.2", 8443, None, "Cloudflare", 900.0, 4000);

        let snap_a = TelemetrySnapshot {
            connections: vec![c1.clone(), c2.clone(), c3.clone()],
            ..Default::default()
        };
        let snap_b = TelemetrySnapshot {
            connections: vec![c3, c2, c1],
            ..Default::default()
        };

        let state_ip = TrafficGraphState::default();
        let agg_a = aggregate_filtered_connections(&snap_a, &state_ip, "");
        let agg_b = aggregate_filtered_connections(&snap_b, &state_ip, "");
        assert_eq!(agg_a.dests["104.16.1.1"].label, "cdn.example.com");
        assert_eq!(agg_b.dests["104.16.1.1"].label, "cdn.example.com");
        let ports_a: Vec<u16> = agg_a.edges[&("chrome".into(), "104.16.1.1".into())]
            .ports
            .iter()
            .copied()
            .collect();
        let ports_b: Vec<u16> = agg_b.edges[&("chrome".into(), "104.16.1.1".into())]
            .ports
            .iter()
            .copied()
            .collect();
        assert_eq!(ports_a, vec![80, 443]);
        assert_eq!(ports_a, ports_b);

        // Provider grouping selects highest-traffic sample IP regardless of input order.
        let state_prov = TrafficGraphState {
            grouping: GraphGrouping::ByProvider,
            ..Default::default()
        };
        let pagg_a = aggregate_filtered_connections(&snap_a, &state_prov, "");
        let pagg_b = aggregate_filtered_connections(&snap_b, &state_prov, "");
        assert_eq!(pagg_a.dests["prov:Cloudflare"].sample_ip, "104.16.2.2");
        assert_eq!(pagg_b.dests["prov:Cloudflare"].sample_ip, "104.16.2.2");
        assert_eq!(
            pagg_a.edges[&("chrome".into(), "prov:Cloudflare".into())].sample_ip,
            "104.16.2.2"
        );
        assert_eq!(
            pagg_b.edges[&("chrome".into(), "prov:Cloudflare".into())].sample_ip,
            "104.16.2.2"
        );
    }

    #[test]
    fn edge_phase_offset_is_deterministic_and_unit_bounded() {
        let p1 = edge_phase_offset("chrome.exe", "1.1.1.1");
        let p2 = edge_phase_offset("chrome.exe", "1.1.1.1");
        let p3 = edge_phase_offset("chrome.exe", "8.8.8.8");
        assert!((0.0..1.0).contains(&p1));
        assert!((0.0..1.0).contains(&p3));
        assert!((p1 - p2).abs() < f64::EPSILON);
        assert!((p1 - p3).abs() > 1e-6);
    }
}
