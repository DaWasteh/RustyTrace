//! Free-form row tile layout engine for System Tricorder.
//!
//! Direct Rust port of the Lean 4 formally verified specification
//! (`Tricorder/Layout.lean`) from System Tricorder v2.7.9:
//! - Canonical row-break normalization (no leading, trailing, or consecutive `__row__`)
//! - Transactional `move_tile_to_new_row` with source-row-collapse boundary adjustment
//! - Two-pass idempotent additive migration (`merge_layout_tiles`) with semantic anchoring
//! - Dormant hardware tile preservation (`preserve_dormant_layout`)

use crate::tricorder::ROW_BREAK;
use std::collections::{HashMap, HashSet};

/// Split a flat `tile_order` list into non-empty rows of tile IDs (consuming `__row__` sentinels).
pub fn tile_rows(tile_order: &[String]) -> Vec<Vec<String>> {
    let mut rows: Vec<Vec<String>> = vec![Vec::new()];
    for tile_id in tile_order {
        if tile_id == ROW_BREAK {
            if rows.last().is_some_and(|r| !r.is_empty()) {
                rows.push(Vec::new());
            }
        } else if let Some(last) = rows.last_mut() {
            last.push(tile_id.clone());
        }
    }
    rows.into_iter().filter(|r| !r.is_empty()).collect()
}

/// Flatten non-empty rows with exactly one `__row__` sentinel between them.
pub fn flatten_tile_rows(rows: &[Vec<String>]) -> Vec<String> {
    let mut order = Vec::new();
    for row in rows {
        if row.is_empty() {
            continue;
        }
        if !order.is_empty() {
            order.push(ROW_BREAK.to_string());
        }
        order.extend(row.iter().cloned());
    }
    order
}

/// Remove leading, trailing, and consecutive `__row__` sentinels.
pub fn cleanup_rowbreaks(tile_order: &[String]) -> Vec<String> {
    let mut result = Vec::with_capacity(tile_order.len());
    let mut last_was_break = true;
    for item in tile_order {
        if item == ROW_BREAK {
            if !last_was_break {
                result.push(item.clone());
            }
            last_was_break = true;
        } else {
            result.push(item.clone());
            last_was_break = false;
        }
    }
    while result.last().is_some_and(|s| s == ROW_BREAK) {
        result.pop();
    }
    result
}

/// Move one tile transactionally into a new row at an original boundary.
/// - `after_row_idx < 0` -> new row becomes the first row (`0`)
/// - `after_row_idx == N` -> new row inserted after original row `N`
pub fn move_tile_to_new_row(tile_order: &[String], tile_id: &str, after_row_idx: isize) -> Vec<String> {
    if tile_id == ROW_BREAK {
        return tile_order.to_vec();
    }
    let mut rows = tile_rows(tile_order);
    let Some(source_row_idx) = rows.iter().position(|r| r.iter().any(|t| t == tile_id)) else {
        return tile_order.to_vec();
    };

    let mut boundary: usize = if after_row_idx < 0 {
        0
    } else {
        ((after_row_idx as usize).saturating_add(1)).min(rows.len())
    };

    if let Some(pos) = rows[source_row_idx].iter().position(|t| t == tile_id) {
        rows[source_row_idx].remove(pos);
    }
    if rows[source_row_idx].is_empty() {
        rows.remove(source_row_idx);
        if source_row_idx < boundary {
            boundary = boundary.saturating_sub(1);
        }
    }

    let clamped = boundary.min(rows.len());
    rows.insert(clamped, vec![tile_id.to_string()]);
    flatten_tile_rows(&rows)
}

/// Insert `src` immediately before or after `target` in `tile_order`.
pub fn move_tile(tile_order: &[String], src: &str, target: &str, insert_before: bool) -> Vec<String> {
    if src == ROW_BREAK || target == ROW_BREAK || src == target {
        return tile_order.to_vec();
    }
    if !tile_order.iter().any(|s| s == src) || !tile_order.iter().any(|s| s == target) {
        return tile_order.to_vec();
    }
    let mut next = tile_order.to_vec();
    if let Some(pos) = next.iter().position(|s| s == src) {
        next.remove(pos);
    }
    if let Some(mut idx) = next.iter().position(|s| s == target) {
        if !insert_before {
            idx += 1;
        }
        next.insert(idx, src.to_string());
    }
    cleanup_rowbreaks(&next)
}

/// Append `tile_id` to the end of `row_idx`.
pub fn drop_tile_to_row(tile_order: &[String], tile_id: &str, row_idx: usize) -> Vec<String> {
    let rows = tile_rows(tile_order);
    if tile_id == ROW_BREAK || !tile_order.iter().any(|s| s == tile_id) || row_idx >= rows.len() {
        return tile_order.to_vec();
    }
    let Some(last_tid) = rows[row_idx].last() else {
        return tile_order.to_vec();
    };
    if last_tid == tile_id {
        return tile_order.to_vec();
    }
    move_tile(tile_order, tile_id, last_tid, false)
}

/// Toggle a `__row__` sentinel immediately before `tile_id` (no-op for index 0).
pub fn toggle_rowbreak(tile_order: &[String], tile_id: &str) -> Vec<String> {
    if tile_id == ROW_BREAK {
        return tile_order.to_vec();
    }
    let mut next = tile_order.to_vec();
    let Some(idx) = next.iter().position(|s| s == tile_id) else {
        return next;
    };
    if idx > 0 && next[idx - 1] == ROW_BREAK {
        next.remove(idx - 1);
    } else if idx > 0 {
        next.insert(idx, ROW_BREAK.to_string());
    }
    cleanup_rowbreaks(&next)
}

/// Return true if `tile_id` currently begins a non-first row (i.e. preceded by `__row__`).
pub fn has_rowbreak_before(tile_order: &[String], tile_id: &str) -> bool {
    tile_order
        .iter()
        .position(|s| s == tile_id)
        .is_some_and(|idx| idx > 0 && tile_order[idx - 1] == ROW_BREAK)
}

/// Hide `tile_id` (moves from `tile_order` to `hidden_tiles` and cleans up sentinels).
pub fn hide_tile(
    tile_order: &[String],
    hidden_tiles: &[String],
    tile_id: &str,
) -> (Vec<String>, Vec<String>, bool) {
    if tile_id == ROW_BREAK {
        return (tile_order.to_vec(), hidden_tiles.to_vec(), false);
    }
    let Some(pos) = tile_order.iter().position(|s| s == tile_id) else {
        return (tile_order.to_vec(), hidden_tiles.to_vec(), false);
    };
    let mut next_order = tile_order.to_vec();
    next_order.remove(pos);
    let mut next_hidden = hidden_tiles.to_vec();
    if !next_hidden.iter().any(|s| s == tile_id) {
        next_hidden.push(tile_id.to_string());
    }
    (cleanup_rowbreaks(&next_order), next_hidden, true)
}

/// Restore a hidden `tile_id` into `tile_order` (guards against unknown/sentinel IDs).
pub fn show_tile(
    tile_order: &[String],
    hidden_tiles: &[String],
    valid_ids: &HashSet<String>,
    tile_id: &str,
) -> (Vec<String>, Vec<String>, bool) {
    if tile_id == ROW_BREAK || !valid_ids.contains(tile_id) {
        return (tile_order.to_vec(), hidden_tiles.to_vec(), false);
    }
    let mut next_hidden = hidden_tiles.to_vec();
    let mut changed = false;
    if let Some(pos) = next_hidden.iter().position(|s| s == tile_id) {
        next_hidden.remove(pos);
        changed = true;
    }
    let mut next_order = tile_order.to_vec();
    if !next_order.iter().any(|s| s == tile_id) {
        next_order.push(tile_id.to_string());
        changed = true;
    }
    (next_order, next_hidden, changed)
}

/// Return `(anchor_id, insert_before)` for additive layout migrations.
/// Matches `_layout_anchor` / `Tricorder.Layout.layoutAnchor`.
pub fn layout_anchor(tile_id: &str) -> Option<(String, bool)> {
    if tile_id == "cpu_power" {
        return Some(("cpu_total".to_string(), false));
    }
    let rest = tile_id.strip_prefix("gpu_")?;
    let (idx_str, metric) = rest.split_once('_')?;
    if idx_str.is_empty() || !idx_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match metric {
        "total" => Some((format!("gpu_{idx_str}_3d"), true)),
        "power" => Some((format!("gpu_{idx_str}_vram"), false)),
        _ => None,
    }
}

/// Merge new tiles and repair malformed state without losing custom rows.
///
/// Direct two-pass port of `_merge_layout_tiles` / `Tricorder.Layout.mergeLayoutTiles`:
/// 1. Strips unknown IDs, duplicates, and redundant `__row__` sentinels.
/// 2. Restores missing unanchored default tiles (placing an anchor next to its visible
///    dependent if one already exists) and puts non-default unanchored tiles into `hidden`.
/// 3. Places missing anchored tiles beside their anchor if visible, else marks them `hidden`.
///
/// Guaranteed partition: `visible` and `hidden` are disjoint, duplicate-free, contain no
/// unknown IDs, and their union equals `set(tile_ids)`. Idempotent on re-invocation.
pub fn merge_layout_tiles(
    saved_order: &[String],
    saved_hidden: &[String],
    tile_ids: &[String],
    default_order: &[String],
) -> (Vec<String>, Vec<String>, bool) {
    let valid_ids: HashSet<&str> = tile_ids
        .iter()
        .map(String::as_str)
        .filter(|&id| id != ROW_BREAK)
        .collect();

    let mut order: Vec<String> = Vec::new();
    let mut visible: HashSet<String> = HashSet::new();
    let mut last_was_break = true;
    for item in saved_order {
        if item == ROW_BREAK {
            if !last_was_break {
                order.push(item.clone());
            }
            last_was_break = true;
        } else if valid_ids.contains(item.as_str()) && !visible.contains(item) {
            order.push(item.clone());
            visible.insert(item.clone());
            last_was_break = false;
        }
    }
    while order.last().is_some_and(|s| s == ROW_BREAK) {
        order.pop();
    }

    let mut hidden: Vec<String> = Vec::new();
    let mut hidden_set: HashSet<String> = HashSet::new();
    for item in saved_hidden {
        if valid_ids.contains(item.as_str())
            && !visible.contains(item)
            && !hidden_set.contains(item)
        {
            hidden.push(item.clone());
            hidden_set.insert(item.clone());
        }
    }

    let mut changed = order != saved_order || hidden != saved_hidden;
    let mut known: HashSet<String> = visible.union(&hidden_set).cloned().collect();
    let default_ids: HashSet<&str> = default_order
        .iter()
        .map(String::as_str)
        .filter(|&id| id != ROW_BREAK)
        .collect();
    let mut anchored: Vec<String> = Vec::new();

    // Pass 1: restore missing unanchored tiles (including anchors).
    for tile_id in tile_ids {
        if tile_id == ROW_BREAK || known.contains(tile_id) {
            continue;
        }
        if layout_anchor(tile_id).is_some() {
            anchored.push(tile_id.clone());
            continue;
        }
        if default_ids.contains(tile_id.as_str()) {
            let dependent = tile_ids.iter().find(|candidate| {
                visible.contains(*candidate)
                    && layout_anchor(candidate)
                        .is_some_and(|(anchor, _)| anchor == *tile_id)
            });
            match dependent {
                None => order.push(tile_id.clone()),
                Some(dep) => {
                    let insert_after = layout_anchor(dep).is_some_and(|(_, before)| before);
                    if let Some(pos) = order.iter().position(|s| s == dep) {
                        order.insert(pos + usize::from(insert_after), tile_id.clone());
                    } else {
                        order.push(tile_id.clone());
                    }
                }
            }
            visible.insert(tile_id.clone());
        } else {
            hidden.push(tile_id.clone());
            hidden_set.insert(tile_id.clone());
        }
        known.insert(tile_id.clone());
        changed = true;
    }

    // Pass 2: insert missing anchored tiles relative to their anchors.
    for tile_id in anchored {
        if known.contains(&tile_id) {
            continue;
        }
        let Some((anchor, insert_before)) = layout_anchor(&tile_id) else {
            continue;
        };
        if visible.contains(&anchor) {
            if let Some(pos) = order.iter().position(|s| s == &anchor) {
                let idx = if insert_before { pos } else { pos + 1 };
                order.insert(idx, tile_id.clone());
            } else {
                order.push(tile_id.clone());
            }
            visible.insert(tile_id.clone());
        } else {
            hidden.push(tile_id.clone());
            hidden_set.insert(tile_id.clone());
        }
        known.insert(tile_id);
        changed = true;
    }

    (order, hidden, changed)
}

/// Overlay active edits while retaining temporarily unavailable (dormant) tile IDs.
/// Direct port of `_preserve_dormant_layout` / `Tricorder.Layout.preserveDormantLayout`.
pub fn preserve_dormant_layout(
    active_order: &[String],
    active_hidden: &[String],
    stored_order: &[String],
    stored_hidden: &[String],
    active_ids: &HashSet<String>,
) -> (Vec<String>, Vec<String>) {
    let mut rows = tile_rows(active_order);
    let active_visible: HashSet<&str> = active_order
        .iter()
        .map(String::as_str)
        .filter(|&id| id != ROW_BREAK)
        .collect();
    let stored_rows = tile_rows(stored_order);
    let mut dormant_visible: HashSet<String> = HashSet::new();
    let mut orphan_rows: Vec<Vec<String>> = Vec::new();
    let mut after_tails: HashMap<String, String> = HashMap::new();

    let locate = |rows: &[Vec<String>], target: &str| -> Option<(usize, usize)> {
        for (ri, row) in rows.iter().enumerate() {
            if let Some(ii) = row.iter().position(|s| s == target) {
                return Some((ri, ii));
            }
        }
        None
    };

    for stored_row in &stored_rows {
        let mut index = 0usize;
        while index < stored_row.len() {
            if active_ids.contains(&stored_row[index]) {
                index += 1;
                continue;
            }
            let start = index;
            let mut segment: Vec<String> = Vec::new();
            while index < stored_row.len() && !active_ids.contains(&stored_row[index]) {
                let tid = &stored_row[index];
                if tid != ROW_BREAK && !dormant_visible.contains(tid) {
                    segment.push(tid.clone());
                    dormant_visible.insert(tid.clone());
                }
                index += 1;
            }
            if segment.is_empty() {
                continue;
            }

            let previous = stored_row[..start]
                .iter()
                .rev()
                .find(|tid| active_visible.contains(tid.as_str()));
            let following = stored_row[index..]
                .iter()
                .find(|tid| active_visible.contains(tid.as_str()));

            if let Some(prev) = previous {
                let anchor = after_tails
                    .get(prev.as_str())
                    .map(String::as_str)
                    .unwrap_or(prev.as_str());
                if let Some((ri, ii)) = locate(&rows, anchor) {
                    let tail = segment.last().cloned().unwrap_or_default();
                    let insert_at = ii + 1;
                    rows[ri].splice(insert_at..insert_at, segment);
                    after_tails.insert(prev.clone(), tail);
                    continue;
                }
            }
            if let Some(foll) = following {
                if let Some((ri, ii)) = locate(&rows, foll.as_str()) {
                    rows[ri].splice(ii..ii, segment);
                    continue;
                }
            }
            orphan_rows.push(segment);
        }
    }

    rows.extend(orphan_rows);
    let persisted_order = flatten_tile_rows(&rows);

    let mut persisted_hidden: Vec<String> = Vec::new();
    let mut seen_hidden: HashSet<String> = HashSet::new();
    for tid in active_hidden {
        if active_ids.contains(tid) && seen_hidden.insert(tid.clone()) {
            persisted_hidden.push(tid.clone());
        }
    }
    for tid in stored_hidden {
        if tid != ROW_BREAK
            && !active_ids.contains(tid)
            && !dormant_visible.contains(tid)
            && seen_hidden.insert(tid.clone())
        {
            persisted_hidden.push(tid.clone());
        }
    }
    (persisted_order, persisted_hidden)
}

/// Build the factory reset order/hidden vectors for the currently registered tile IDs.
pub fn reset_to_default(tile_ids: &[String], default_order: &[String]) -> (Vec<String>, Vec<String>) {
    let valid: HashSet<&str> = tile_ids.iter().map(String::as_str).collect();
    let order = cleanup_rowbreaks(
        &default_order
            .iter()
            .filter(|id| id.as_str() == ROW_BREAK || valid.contains(id.as_str()))
            .cloned()
            .collect::<Vec<_>>(),
    );
    let visible: HashSet<&str> = order.iter().map(String::as_str).collect();
    let hidden = tile_ids
        .iter()
        .filter(|id| id.as_str() != ROW_BREAK && !visible.contains(id.as_str()))
        .cloned()
        .collect();
    (order, hidden)
}
