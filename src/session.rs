//! Multi-session analysis state manager with immutable original binary images,
//! full annotation/patch undo-redo history, bounded LRU decompile cache,
//! and unified address resolution.

use crate::hash_util::{format_va, now_unix_secs};
use crate::protocol::ToolError;
use crate::security::{MAX_MAX_SESSIONS, MIN_MAX_SESSIONS, validate_session_slug};
use rustc_hash::FxHashMap;
use serde_json::{Value, json};
use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use void_reverse::core::analyzer::{analyze_binary, reanalyze_after_patches};
use void_reverse::core::demangle::short_demangled_name;
use void_reverse::core::loader::{
    load_binary, load_binary_from_bytes, load_raw_binary, load_raw_bytes,
};
use void_reverse::core::project::load_project;
use void_reverse::core::types::{
    AnalysisResult, Architecture, BinaryFormat, BinaryImage, BytePatch, FunctionInfo,
    ProjectAnnotations,
};
use void_reverse::core::types_db::{TypeDb, TypeEntry};
use void_reverse::decompiler::{DecompiledFunction, decompile_function};

/// Maximum entries kept in each session's undo/redo history stacks.
pub const MAX_UNDO_HISTORY: usize = 512;
/// Default capacity of each session's LRU decompile cache (in functions).
pub const DEFAULT_DECOMPILE_CACHE_CAPACITY: usize = 256;

/// Reversible session mutation recorded in `undo_stack` / `redo_stack`.
#[derive(Debug, Clone)]
pub enum SessionUndoEntry {
    Rename {
        va: u64,
        prev: Option<String>,
        next: Option<String>,
    },
    BatchRename {
        entries: Vec<(u64, Option<String>, Option<String>)>,
    },
    Comment {
        va: u64,
        prev: Option<String>,
        next: Option<String>,
    },
    AnteriorComment {
        va: u64,
        prev: Option<String>,
        next: Option<String>,
    },
    Prototype {
        va: u64,
        prev: Option<String>,
        next: Option<String>,
    },
    VarRename {
        func_va: u64,
        orig_name: String,
        prev: Option<String>,
        next: Option<String>,
    },
    VarType {
        func_va: u64,
        var_name: String,
        prev: Option<String>,
        next: Option<String>,
    },
    BookmarkAdd {
        va: u64,
        note: Option<String>,
    },
    BookmarkRemove {
        va: u64,
        prev_note: Option<String>,
    },
    BookmarkNote {
        va: u64,
        prev: Option<String>,
        next: Option<String>,
    },
    PatchAdd {
        patch: BytePatch,
    },
    PatchRemove {
        index: usize,
        patch: BytePatch,
    },
    PatchesCleared {
        prev: Vec<BytePatch>,
    },
    TypeUpsert {
        name: String,
        prev: Option<TypeEntry>,
        next: TypeEntry,
    },
    TypeDelete {
        name: String,
        prev: TypeEntry,
    },
    AnnotationsSnapshot {
        label: String,
        prev: Box<ProjectAnnotations>,
        next: Box<ProjectAnnotations>,
        patches_changed: bool,
    },
}

impl SessionUndoEntry {
    pub fn describe(&self) -> String {
        match self {
            Self::Rename { va, next, .. } => match next {
                Some(n) => format!("rename {} -> {n}", format_va(*va)),
                None => format!("clear rename at {}", format_va(*va)),
            },
            Self::BatchRename { entries } => format!("batch rename ({} symbols)", entries.len()),
            Self::Comment { va, .. } => format!("comment at {}", format_va(*va)),
            Self::AnteriorComment { va, .. } => format!("anterior comment at {}", format_va(*va)),
            Self::Prototype { va, .. } => format!("prototype at {}", format_va(*va)),
            Self::VarRename {
                func_va, orig_name, ..
            } => format!("rename var '{orig_name}' in {}", format_va(*func_va)),
            Self::VarType {
                func_va, var_name, ..
            } => format!("retype var '{var_name}' in {}", format_va(*func_va)),
            Self::BookmarkAdd { va, .. } => format!("add bookmark at {}", format_va(*va)),
            Self::BookmarkRemove { va, .. } => format!("remove bookmark at {}", format_va(*va)),
            Self::BookmarkNote { va, .. } => format!("bookmark note at {}", format_va(*va)),
            Self::PatchAdd { patch } => {
                format!(
                    "patch {} bytes at {}",
                    patch.patched.len(),
                    format_va(patch.va)
                )
            }
            Self::PatchRemove { patch, .. } => {
                format!(
                    "revert patch ({} bytes) at {}",
                    patch.patched.len(),
                    format_va(patch.va)
                )
            }
            Self::PatchesCleared { prev } => format!("clear {} patch(es)", prev.len()),
            Self::TypeUpsert { name, .. } => format!("define type '{name}'"),
            Self::TypeDelete { name, .. } => format!("delete type '{name}'"),
            Self::AnnotationsSnapshot { label, .. } => label.clone(),
        }
    }
}

/// Bounded LRU cache for decompiled functions keyed by `(func_va, generation)`.
#[derive(Debug)]
pub struct LruDecompileCache {
    capacity: usize,
    generation: u64,
    entries: FxHashMap<u64, (u64, Arc<DecompiledFunction>)>,
    order: VecDeque<u64>,
}

impl LruDecompileCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            generation: 0,
            entries: FxHashMap::default(),
            order: VecDeque::new(),
        }
    }

    pub fn get(&mut self, func_va: u64) -> Option<Arc<DecompiledFunction>> {
        let (entry_gen, df) = self.entries.get(&func_va)?;
        if *entry_gen != self.generation {
            self.entries.remove(&func_va);
            self.remove_from_order(func_va);
            return None;
        }
        let cloned = Arc::clone(df);
        self.touch(func_va);
        Some(cloned)
    }

    /// Reads an entry without updating LRU recency (useful under a read lock).
    pub fn peek(&self, func_va: u64) -> Option<Arc<DecompiledFunction>> {
        let (entry_gen, df) = self.entries.get(&func_va)?;
        if *entry_gen == self.generation {
            Some(Arc::clone(df))
        } else {
            None
        }
    }

    pub fn insert(&mut self, func_va: u64, df: Arc<DecompiledFunction>) {
        if self.entries.contains_key(&func_va) {
            self.entries.insert(func_va, (self.generation, df));
            self.touch(func_va);
            return;
        }
        while self.entries.len() >= self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            } else {
                break;
            }
        }
        self.entries.insert(func_va, (self.generation, df));
        self.order.push_back(func_va);
    }

    pub fn invalidate_func(&mut self, func_va: u64) {
        if self.entries.remove(&func_va).is_some() {
            self.remove_from_order(func_va);
        }
    }

    pub fn clear(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.entries.clear();
        self.order.clear();
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    fn touch(&mut self, func_va: u64) {
        self.remove_from_order(func_va);
        self.order.push_back(func_va);
    }

    fn remove_from_order(&mut self, func_va: u64) {
        if let Some(pos) = self.order.iter().position(|&v| v == func_va) {
            self.order.remove(pos);
        }
    }
}

/// Complete state of a single loaded binary analysis session.
#[derive(Debug)]
pub struct Session {
    pub id: String,
    pub opened_unix: u64,
    /// Strictly immutable original binary image (never mutated by patches).
    pub original_image: Arc<BinaryImage>,
    /// Current analysis state (rebuilt from `original_image` when patches change).
    pub analysis: Arc<AnalysisResult>,
    /// User annotations, patches, bookmarks, prototypes, variable renames/types, and `TypeDb`.
    pub annotations: ProjectAnnotations,
    /// Canonical path to the binary file on disk, or `None` for inline base64 sessions.
    pub source_path: Option<PathBuf>,
    /// Last saved or loaded `.vrev` / `.voidproj` path.
    pub project_path: Option<PathBuf>,
    /// True when annotations or patches changed since open or last save.
    pub dirty: bool,
    pub undo_stack: Vec<SessionUndoEntry>,
    pub redo_stack: Vec<SessionUndoEntry>,
    pub decompile_cache: LruDecompileCache,
}

impl Session {
    /// Lightweight snapshot for running heavy read-only work (Rayon, decompile, diff) outside locks.
    pub fn snapshot_for_read(&self) -> (Arc<AnalysisResult>, ProjectAnnotations, Arc<BinaryImage>) {
        (
            Arc::clone(&self.analysis),
            self.annotations.clone(),
            Arc::clone(&self.original_image),
        )
    }

    /// Compact JSON summary used by `session_open`, `session_list`, `session_select`, and resources.
    pub fn summary_json(&self, is_active: bool) -> Value {
        let img = &self.analysis.image;
        json!({
            "session_id": self.id,
            "is_active": is_active,
            "file_name": img.file_name,
            "source_path": self.source_path.as_ref().map(|p| p.to_string_lossy().into_owned()),
            "project_path": self.project_path.as_ref().map(|p| p.to_string_lossy().into_owned()),
            "file_size": img.file_size,
            "format": img.format.display_name(),
            "arch": img.arch.display_name(),
            "is_64bit": img.is_64bit,
            "endianness": if img.little_endian { "little" } else { "big" },
            "image_base": format_va(img.image_base),
            "image_base_u64": img.image_base,
            "entry_point": format_va(img.entry_point),
            "entry_point_u64": img.entry_point,
            "functions_count": self.analysis.functions.len(),
            "sections_count": img.sections.len(),
            "imports_count": img.imports.len(),
            "delayed_imports_count": img.delayed_imports.len(),
            "exports_count": img.exports.len(),
            "strings_count": self.analysis.strings.len(),
            "patches_count": self.annotations.patches.len(),
            "renames_count": self.annotations.renames.len(),
            "comments_count": self.annotations.comments.len(),
            "bookmarks_count": self.annotations.bookmarks.len(),
            "user_types_count": self.annotations.types_db.user_entries().count(),
            "decompile_cache_size": self.decompile_cache.len(),
            "decompile_cache_capacity": self.decompile_cache.capacity(),
            "undo_depth": self.undo_stack.len(),
            "redo_depth": self.redo_stack.len(),
            "dirty": self.dirty,
            "analysis_time_ms": self.analysis.analysis_time_ms,
            "opened_unix": self.opened_unix,
        })
    }

    /// Returns a merged `TypeDb` ensuring target standard builtins are always present.
    pub fn ensure_builtin_types(&mut self) {
        let mut base = self.analysis.default_types.clone();
        base.rebuild_index();
        self.annotations.types_db.rebuild_index();
        base.merge_from(&self.annotations.types_db);
        base.rebuild_index();
        self.annotations.types_db = base;
    }

    /// Pushes a reversible action onto `undo_stack`, clears `redo_stack`, and marks `dirty`.
    pub fn push_undo(&mut self, entry: SessionUndoEntry) {
        self.redo_stack.clear();
        if self.undo_stack.len() >= MAX_UNDO_HISTORY {
            let overflow = self.undo_stack.len() + 1 - MAX_UNDO_HISTORY;
            self.undo_stack.drain(0..overflow);
        }
        self.undo_stack.push(entry);
        self.dirty = true;
    }

    /// Undoes up to `steps` entries from `undo_stack`, returning human-readable descriptions.
    pub fn undo(&mut self, steps: usize) -> Result<Vec<String>, ToolError> {
        let mut undone = Vec::new();
        let mut patches_dirty = false;
        let mut clear_all_cache = false;
        let mut dirty_funcs = Vec::new();

        for _ in 0..steps {
            let Some(entry) = self.undo_stack.pop() else {
                break;
            };
            undone.push(entry.describe());
            match &entry {
                SessionUndoEntry::Rename { va, prev, .. } => {
                    set_opt_map(&mut self.annotations.renames, *va, prev.clone());
                    clear_all_cache = true;
                }
                SessionUndoEntry::BatchRename { entries } => {
                    for (va, prev, _) in entries {
                        set_opt_map(&mut self.annotations.renames, *va, prev.clone());
                    }
                    clear_all_cache = true;
                }
                SessionUndoEntry::Comment { va, prev, .. } => {
                    set_opt_map(&mut self.annotations.comments, *va, prev.clone());
                    if let Some(f) = self.find_containing_function(*va) {
                        dirty_funcs.push(f.va);
                    } else {
                        clear_all_cache = true;
                    }
                }
                SessionUndoEntry::AnteriorComment { va, prev, .. } => {
                    set_opt_map(&mut self.annotations.anterior_comments, *va, prev.clone());
                    if let Some(f) = self.find_containing_function(*va) {
                        dirty_funcs.push(f.va);
                    }
                }
                SessionUndoEntry::Prototype { va, prev, .. } => {
                    set_opt_map(&mut self.annotations.func_prototypes, *va, prev.clone());
                    clear_all_cache = true;
                }
                SessionUndoEntry::VarRename {
                    func_va,
                    orig_name,
                    prev,
                    ..
                } => {
                    set_nested_opt(
                        &mut self.annotations.var_renames,
                        *func_va,
                        orig_name,
                        prev.clone(),
                    );
                    dirty_funcs.push(*func_va);
                }
                SessionUndoEntry::VarType {
                    func_va,
                    var_name,
                    prev,
                    ..
                } => {
                    set_nested_opt(
                        &mut self.annotations.var_types,
                        *func_va,
                        var_name,
                        prev.clone(),
                    );
                    dirty_funcs.push(*func_va);
                }
                SessionUndoEntry::BookmarkAdd { va, .. } => {
                    self.annotations.bookmarks.retain(|b| b != va);
                    self.annotations.bookmark_notes.remove(va);
                }
                SessionUndoEntry::BookmarkRemove { va, prev_note } => {
                    if !self.annotations.bookmarks.contains(va) {
                        self.annotations.bookmarks.push(*va);
                    }
                    set_opt_map(&mut self.annotations.bookmark_notes, *va, prev_note.clone());
                }
                SessionUndoEntry::BookmarkNote { va, prev, .. } => {
                    set_opt_map(&mut self.annotations.bookmark_notes, *va, prev.clone());
                }
                SessionUndoEntry::PatchAdd { .. } => {
                    self.annotations.patches.pop();
                    patches_dirty = true;
                    clear_all_cache = true;
                }
                SessionUndoEntry::PatchRemove { index, patch } => {
                    let idx = (*index).min(self.annotations.patches.len());
                    self.annotations.patches.insert(idx, patch.clone());
                    patches_dirty = true;
                    clear_all_cache = true;
                }
                SessionUndoEntry::PatchesCleared { prev } => {
                    self.annotations.patches = prev.clone();
                    patches_dirty = true;
                    clear_all_cache = true;
                }
                SessionUndoEntry::TypeUpsert { name, prev, .. } => {
                    match prev {
                        Some(old) => self.annotations.types_db.upsert(old.clone()),
                        None => {
                            self.annotations.types_db.remove(name);
                        }
                    }
                    self.annotations.types_db.rebuild_index();
                    clear_all_cache = true;
                }
                SessionUndoEntry::TypeDelete { prev, .. } => {
                    self.annotations.types_db.upsert(prev.clone());
                    self.annotations.types_db.rebuild_index();
                    clear_all_cache = true;
                }
                SessionUndoEntry::AnnotationsSnapshot {
                    prev,
                    patches_changed,
                    ..
                } => {
                    self.annotations = (**prev).clone();
                    self.annotations.types_db.rebuild_index();
                    if *patches_changed {
                        patches_dirty = true;
                    }
                    clear_all_cache = true;
                }
            }
            self.redo_stack.push(entry);
        }

        if !undone.is_empty() {
            self.dirty = true;
        }
        if patches_dirty {
            self.reapply_patches()?;
        } else if clear_all_cache {
            self.decompile_cache.clear();
        } else {
            for fva in dirty_funcs {
                self.decompile_cache.invalidate_func(fva);
            }
        }
        Ok(undone)
    }

    /// Redoes up to `steps` entries from `redo_stack`, returning human-readable descriptions.
    pub fn redo(&mut self, steps: usize) -> Result<Vec<String>, ToolError> {
        let mut redone = Vec::new();
        let mut patches_dirty = false;
        let mut clear_all_cache = false;
        let mut dirty_funcs = Vec::new();

        for _ in 0..steps {
            let Some(entry) = self.redo_stack.pop() else {
                break;
            };
            redone.push(entry.describe());
            match &entry {
                SessionUndoEntry::Rename { va, next, .. } => {
                    set_opt_map(&mut self.annotations.renames, *va, next.clone());
                    clear_all_cache = true;
                }
                SessionUndoEntry::BatchRename { entries } => {
                    for (va, _, next) in entries {
                        set_opt_map(&mut self.annotations.renames, *va, next.clone());
                    }
                    clear_all_cache = true;
                }
                SessionUndoEntry::Comment { va, next, .. } => {
                    set_opt_map(&mut self.annotations.comments, *va, next.clone());
                    if let Some(f) = self.find_containing_function(*va) {
                        dirty_funcs.push(f.va);
                    } else {
                        clear_all_cache = true;
                    }
                }
                SessionUndoEntry::AnteriorComment { va, next, .. } => {
                    set_opt_map(&mut self.annotations.anterior_comments, *va, next.clone());
                    if let Some(f) = self.find_containing_function(*va) {
                        dirty_funcs.push(f.va);
                    }
                }
                SessionUndoEntry::Prototype { va, next, .. } => {
                    set_opt_map(&mut self.annotations.func_prototypes, *va, next.clone());
                    clear_all_cache = true;
                }
                SessionUndoEntry::VarRename {
                    func_va,
                    orig_name,
                    next,
                    ..
                } => {
                    set_nested_opt(
                        &mut self.annotations.var_renames,
                        *func_va,
                        orig_name,
                        next.clone(),
                    );
                    dirty_funcs.push(*func_va);
                }
                SessionUndoEntry::VarType {
                    func_va,
                    var_name,
                    next,
                    ..
                } => {
                    set_nested_opt(
                        &mut self.annotations.var_types,
                        *func_va,
                        var_name,
                        next.clone(),
                    );
                    dirty_funcs.push(*func_va);
                }
                SessionUndoEntry::BookmarkAdd { va, note } => {
                    if !self.annotations.bookmarks.contains(va) {
                        self.annotations.bookmarks.push(*va);
                    }
                    set_opt_map(&mut self.annotations.bookmark_notes, *va, note.clone());
                }
                SessionUndoEntry::BookmarkRemove { va, .. } => {
                    self.annotations.bookmarks.retain(|b| b != va);
                    self.annotations.bookmark_notes.remove(va);
                }
                SessionUndoEntry::BookmarkNote { va, next, .. } => {
                    set_opt_map(&mut self.annotations.bookmark_notes, *va, next.clone());
                }
                SessionUndoEntry::PatchAdd { patch } => {
                    self.annotations.patches.push(patch.clone());
                    patches_dirty = true;
                    clear_all_cache = true;
                }
                SessionUndoEntry::PatchRemove { index, .. } => {
                    if *index < self.annotations.patches.len() {
                        self.annotations.patches.remove(*index);
                    }
                    patches_dirty = true;
                    clear_all_cache = true;
                }
                SessionUndoEntry::PatchesCleared { .. } => {
                    self.annotations.patches.clear();
                    patches_dirty = true;
                    clear_all_cache = true;
                }
                SessionUndoEntry::TypeUpsert { next, .. } => {
                    self.annotations.types_db.upsert(next.clone());
                    self.annotations.types_db.rebuild_index();
                    clear_all_cache = true;
                }
                SessionUndoEntry::TypeDelete { name, .. } => {
                    self.annotations.types_db.remove(name);
                    self.annotations.types_db.rebuild_index();
                    clear_all_cache = true;
                }
                SessionUndoEntry::AnnotationsSnapshot {
                    next,
                    patches_changed,
                    ..
                } => {
                    self.annotations = (**next).clone();
                    self.annotations.types_db.rebuild_index();
                    if *patches_changed {
                        patches_dirty = true;
                    }
                    clear_all_cache = true;
                }
            }
            self.undo_stack.push(entry);
        }

        if !redone.is_empty() {
            self.dirty = true;
        }
        if patches_dirty {
            self.reapply_patches()?;
        } else if clear_all_cache {
            self.decompile_cache.clear();
        } else {
            for fva in dirty_funcs {
                self.decompile_cache.invalidate_func(fva);
            }
        }
        Ok(redone)
    }

    /// Re-applies the cumulative `annotations.patches` list cleanly on top of the immutable
    /// `original_image` and re-analyzes affected functions, clearing the decompile cache.
    pub fn reapply_patches(&mut self) -> Result<Vec<u64>, ToolError> {
        // Pre-validate every patch range against `original_image` before mutating `self.analysis`.
        for (i, p) in self.annotations.patches.iter().enumerate() {
            let Some(off) = self.original_image.va_to_offset(p.va) else {
                return Err(ToolError::patch(format!(
                    "patch #{i} VA {} does not map to a file offset",
                    format_va(p.va)
                )));
            };
            let end = off.checked_add(p.patched.len()).ok_or_else(|| {
                ToolError::patch(format!("patch #{i} at {} overflows offset", format_va(p.va)))
            })?;
            if end > self.original_image.data.len() {
                return Err(ToolError::patch(format!(
                    "patch #{i} at {} ({} bytes) exceeds image size ({} bytes)",
                    format_va(p.va),
                    p.patched.len(),
                    self.original_image.data.len()
                )));
            }
        }

        let analysis_mut = Arc::make_mut(&mut self.analysis);
        analysis_mut.image = Arc::clone(&self.original_image);
        let touched = reanalyze_after_patches(analysis_mut, &self.annotations.patches)
            .map_err(|e| ToolError::patch(format!("patch reanalysis failed: {e}")))?;
        self.decompile_cache.clear();
        Ok(touched)
    }

    /// Runs a full `analyze_binary` pass over `original_image` with active patches applied.
    pub fn full_reanalyze(&mut self) -> Result<u64, ToolError> {
        let patched_img = if self.annotations.patches.is_empty() {
            Arc::clone(&self.original_image)
        } else {
            Arc::new(
                self.original_image
                    .with_patched_bytes(&self.annotations.patches)
                    .map_err(|e| ToolError::patch(format!("failed to apply patches: {e}")))?,
            )
        };
        let next = analyze_binary(patched_img, None)
            .map_err(|e| ToolError::analysis(format!("full reanalysis failed: {e}")))?;
        let elapsed = next.analysis_time_ms;
        self.analysis = Arc::new(next);
        self.decompile_cache.clear();
        Ok(elapsed)
    }

    /// Finds the function containing `va` (exact entry VA preferred, otherwise tightest `[va, end_va)`).
    pub fn find_containing_function(&self, va: u64) -> Option<&FunctionInfo> {
        if let Some(f) = self.analysis.function_at(va) {
            return Some(f);
        }
        self.analysis
            .functions
            .iter()
            .filter(|f| va >= f.va && va < f.end_va)
            .min_by_key(|f| f.end_va.saturating_sub(f.va))
    }

    /// Returns a cached decompilation for `func_va`, or computes and caches it.
    pub fn get_or_decompile(
        &mut self,
        func_va: u64,
        bypass_cache: bool,
    ) -> (Arc<DecompiledFunction>, bool) {
        if !bypass_cache
            && let Some(hit) = self.decompile_cache.get(func_va)
        {
            return (hit, true);
        }
        let df = Arc::new(decompile_function(
            &self.analysis,
            func_va,
            &self.annotations,
        ));
        self.decompile_cache.insert(func_va, Arc::clone(&df));
        (df, false)
    }

    /// Merges or replaces `self.annotations` with `incoming`, preserving built-in target types.
    /// Returns `(patches_changed, touched_functions)`.
    pub fn apply_annotations(
        &mut self,
        mut incoming: ProjectAnnotations,
        replace: bool,
        record_undo_label: Option<&str>,
    ) -> Result<(bool, Vec<u64>), ToolError> {
        incoming.types_db.rebuild_index();
        let prev_snapshot = record_undo_label.map(|_| Box::new(self.annotations.clone()));
        let prev_patches = self.annotations.patches.clone();

        if replace {
            let mut merged_types = self.analysis.default_types.clone();
            merged_types.rebuild_index();
            merged_types.merge_from(&incoming.types_db);
            merged_types.rebuild_index();
            incoming.types_db = merged_types;
            if incoming.binary_path.is_empty() {
                incoming.binary_path = self.annotations.binary_path.clone();
            }
            self.annotations = incoming;
        } else {
            for (k, v) in incoming.renames {
                self.annotations.renames.insert(k, v);
            }
            for (k, v) in incoming.comments {
                self.annotations.comments.insert(k, v);
            }
            for (k, v) in incoming.anterior_comments {
                self.annotations.anterior_comments.insert(k, v);
            }
            for b in incoming.bookmarks {
                if !self.annotations.bookmarks.contains(&b) {
                    self.annotations.bookmarks.push(b);
                }
            }
            for (k, v) in incoming.bookmark_notes {
                self.annotations.bookmark_notes.insert(k, v);
            }
            for (k, v) in incoming.func_prototypes {
                self.annotations.func_prototypes.insert(k, v);
            }
            for (fva, map) in incoming.var_renames {
                let target = self.annotations.var_renames.entry(fva).or_default();
                for (orig, new_name) in map {
                    target.insert(orig, new_name);
                }
            }
            for (fva, map) in incoming.var_types {
                let target = self.annotations.var_types.entry(fva).or_default();
                for (vn, ty) in map {
                    target.insert(vn, ty);
                }
            }
            for patch in incoming.patches {
                if !self.annotations.patches.contains(&patch) {
                    self.annotations.patches.push(patch);
                }
            }
            self.annotations.types_db.merge_from(&incoming.types_db);
            self.annotations.types_db.rebuild_index();
        }

        let patches_changed = self.annotations.patches != prev_patches;
        let touched = if patches_changed {
            self.reapply_patches()?
        } else {
            self.decompile_cache.clear();
            Vec::new()
        };

        if let (Some(label), Some(prev)) = (record_undo_label, prev_snapshot) {
            self.push_undo(SessionUndoEntry::AnnotationsSnapshot {
                label: label.to_string(),
                prev,
                next: Box::new(self.annotations.clone()),
                patches_changed,
            });
        } else {
            self.dirty = true;
        }

        Ok((patches_changed, touched))
    }

    /// Unified address resolver accepting a JSON integer VA or string form.
    ///
    /// Supported string forms (in exact precedence order):
    /// 1. `"off:0x..."` / `"off:1234"` -> file offset converted to VA via `image.offset_to_va`
    /// 2. `"sec:<name>"` / `"sec:<name>+0x<off>"` / `"sec:<name>+<dec>"` -> section base VA + offset
    /// 3. `"0x..."` / `"0X..."` / `"<hex>h"` -> hex virtual address
    /// 4. Plain decimal digits -> virtual address
    /// 5. Exact match in `annotations.renames` (case-sensitive, then case-insensitive)
    /// 6. Exact match in functions, symbols, exports, imports, delayed imports, PLT stubs
    ///    (raw, demangled, or short demangled; case-sensitive, then case-insensitive)
    pub fn resolve_address(&self, val: &Value) -> Result<u64, ToolError> {
        match val {
            Value::Number(n) => n.as_u64().ok_or_else(|| {
                ToolError::invalid_address(format!(
                    "address number must be a non-negative u64 (got {n})"
                ))
            }),
            Value::String(s) => self.resolve_address_str(s),
            _ => Err(ToolError::invalid_address(
                "address must be a non-negative integer or string (hex VA, decimal VA, 'off:...', 'sec:...', or symbol name)",
            )),
        }
    }

    /// Resolves a string address expression (see [`Session::resolve_address`]).
    pub fn resolve_address_str(&self, raw: &str) -> Result<u64, ToolError> {
        let s = raw.trim();
        if s.is_empty() {
            return Err(ToolError::invalid_address("address string must not be empty"));
        }

        // 1. File offset prefix: `off:0x100` or `off:256`
        if let Some(rest) = s
            .strip_prefix("off:")
            .or_else(|| s.strip_prefix("OFF:"))
            .or_else(|| s.strip_prefix("Off:"))
        {
            let off_u64 = parse_hex_or_dec_u64(rest.trim()).ok_or_else(|| {
                ToolError::invalid_address(format!("invalid file offset syntax: '{raw}'"))
            })?;
            let off = usize::try_from(off_u64).map_err(|_| {
                ToolError::invalid_address(format!("file offset overflow: '{raw}'"))
            })?;
            return self.analysis.image.offset_to_va(off).ok_or_else(|| {
                ToolError::invalid_address(format!(
                    "file offset 0x{off:x} does not map to any virtual address"
                ))
            });
        }

        // 2. Section-relative syntax: `sec:.text` or `sec:.text+0x20`
        if let Some(rest) = s
            .strip_prefix("sec:")
            .or_else(|| s.strip_prefix("SEC:"))
            .or_else(|| s.strip_prefix("Sec:"))
        {
            let (sec_name, disp) = if let Some((name, off_str)) = rest.split_once('+') {
                let d = parse_hex_or_dec_u64(off_str.trim()).ok_or_else(|| {
                    ToolError::invalid_address(format!(
                        "invalid offset in section expression '{raw}'"
                    ))
                })?;
                (name.trim(), d)
            } else {
                (rest.trim(), 0u64)
            };
            let sec = self
                .analysis
                .image
                .sections
                .iter()
                .find(|sec| sec.name == sec_name)
                .or_else(|| {
                    self.analysis
                        .image
                        .sections
                        .iter()
                        .find(|sec| sec.name.eq_ignore_ascii_case(sec_name))
                })
                .ok_or_else(|| {
                    let names: Vec<String> = self
                        .analysis
                        .image
                        .sections
                        .iter()
                        .take(5)
                        .map(|sec| sec.name.clone())
                        .collect();
                    ToolError::invalid_address(format!("unknown section '{sec_name}' in '{raw}'"))
                        .with_details(json!({ "candidates": names }))
                })?;
            return sec.va.checked_add(disp).ok_or_else(|| {
                ToolError::invalid_address(format!("section address overflow in '{raw}'"))
            });
        }

        // 3. Explicit hexadecimal (`0x...`, `0X...`, or `<hex_digits>h`)
        if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            let cleaned: String = hex.chars().filter(|&c| c != '_').collect();
            return u64::from_str_radix(&cleaned, 16).map_err(|_| {
                ToolError::invalid_address(format!("invalid hexadecimal VA: '{raw}'"))
            });
        }
        if (s.ends_with('h') || s.ends_with('H')) && s.len() >= 2 {
            let body = &s[..s.len() - 1];
            let cleaned: String = body.chars().filter(|&c| c != '_').collect();
            if !cleaned.is_empty() && cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
                return u64::from_str_radix(&cleaned, 16).map_err(|_| {
                    ToolError::invalid_address(format!("hexadecimal VA overflow: '{raw}'"))
                });
            }
        }

        // 4. Plain decimal VA
        if s.bytes().all(|b| b.is_ascii_digit() || b == b'_') && s.bytes().any(|b| b.is_ascii_digit()) {
            let cleaned: String = s.chars().filter(|&c| c != '_').collect();
            return cleaned.parse::<u64>().map_err(|_| {
                ToolError::invalid_address(format!("decimal VA overflow: '{raw}'"))
            });
        }

        // 5. User renames (case-sensitive then case-insensitive)
        if let Some((&va, _)) = self.annotations.renames.iter().find(|(_, name)| name.as_str() == s) {
            return Ok(va);
        }
        if let Some((&va, _)) = self
            .annotations
            .renames
            .iter()
            .find(|(_, name)| name.eq_ignore_ascii_case(s))
        {
            return Ok(va);
        }

        // 6. Functions, symbol maps, exports, imports, delayed imports, PLT stubs
        if let Some(va) = self.lookup_symbol_exact(s, false) {
            return Ok(va);
        }
        if let Some(va) = self.lookup_symbol_exact(s, true) {
            return Ok(va);
        }

        // 7. Collect up to 5 closest candidates for clear diagnostics.
        let candidates = self.suggest_symbol_candidates(s, 5);
        let mut err = ToolError::invalid_address(format!(
            "could not resolve address or symbol '{raw}'"
        ))
        .with_hint("Provide a hex VA (0x...), decimal VA, 'off:0x...', 'sec:.text+0x10', or exact symbol/rename.");
        if !candidates.is_empty() {
            err = err.with_details(json!({ "candidates": candidates }));
        }
        Err(err)
    }

    fn lookup_symbol_exact(&self, query: &str, ignore_case: bool) -> Option<u64> {
        let eq = |candidate: &str| {
            if ignore_case {
                candidate.eq_ignore_ascii_case(query)
            } else {
                candidate == query
            }
        };

        for f in &self.analysis.functions {
            if eq(&f.name) {
                return Some(f.va);
            }
            if let Some(d) = &f.demangled_name {
                if eq(d) {
                    return Some(f.va);
                }
                let short = short_demangled_name(&f.name);
                if eq(&short) {
                    return Some(f.va);
                }
            }
        }
        for (&va, name) in &self.analysis.symbol_by_va {
            if eq(name) {
                return Some(va);
            }
        }
        for (&va, name) in &self.analysis.demangled_by_va {
            if eq(name) || eq(&short_demangled_name(name)) {
                return Some(va);
            }
        }
        for sym in self
            .analysis
            .image
            .exports
            .iter()
            .chain(self.analysis.image.imports.iter())
            .chain(self.analysis.image.delayed_imports.iter())
            .chain(self.analysis.image.symbols.iter())
        {
            if eq(&sym.name) {
                return Some(sym.va);
            }
            if let Some(d) = &sym.demangled
                && (eq(d) || eq(&short_demangled_name(&sym.name)))
            {
                return Some(sym.va);
            }
        }
        for plt in &self.analysis.image.plt_stubs {
            if eq(&plt.name) {
                return Some(plt.stub_va);
            }
        }
        None
    }

    fn suggest_symbol_candidates(&self, query: &str, limit: usize) -> Vec<Value> {
        let q = query.to_ascii_lowercase();
        let mut out: Vec<(u8, u64, String)> = Vec::new();
        let mut seen: Vec<(u64, String)> = Vec::new();

        let mut consider = |va: u64, name: &str| {
            let nl = name.to_ascii_lowercase();
            let rank = if nl.starts_with(&q) {
                0u8
            } else if nl.contains(&q) {
                1u8
            } else if q.len() >= 3 && q.contains(&nl) && nl.len() >= 3 {
                2u8
            } else {
                return;
            };
            if seen.iter().any(|(sva, sname)| *sva == va && sname == name) {
                return;
            }
            seen.push((va, name.to_string()));
            out.push((rank, va, name.to_string()));
        };

        for (&va, name) in &self.annotations.renames {
            consider(va, name);
        }
        for f in &self.analysis.functions {
            consider(f.va, &f.name);
            if let Some(d) = &f.demangled_name {
                consider(f.va, d);
            }
        }
        for sym in self
            .analysis
            .image
            .exports
            .iter()
            .chain(self.analysis.image.imports.iter())
            .chain(self.analysis.image.delayed_imports.iter())
        {
            consider(sym.va, &sym.name);
        }
        for plt in &self.analysis.image.plt_stubs {
            consider(plt.stub_va, &plt.name);
        }

        out.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.2.len().cmp(&b.2.len())).then_with(|| a.1.cmp(&b.1)));
        out.truncate(limit);
        out.into_iter()
            .map(|(_, va, name)| json!({ "name": name, "va": format_va(va) }))
            .collect()
    }
}

fn parse_hex_or_dec_u64(s: &str) -> Option<u64> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        let cleaned: String = hex.chars().filter(|&c| c != '_').collect();
        u64::from_str_radix(&cleaned, 16).ok()
    } else if let Some(hex) = s.strip_suffix('h').or_else(|| s.strip_suffix('H')) {
        let cleaned: String = hex.chars().filter(|&c| c != '_').collect();
        u64::from_str_radix(&cleaned, 16).ok()
    } else {
        let cleaned: String = s.chars().filter(|&c| c != '_').collect();
        cleaned.parse::<u64>().ok()
    }
}

fn set_opt_map(map: &mut FxHashMap<u64, String>, va: u64, val: Option<String>) {
    match val {
        Some(v) if !v.is_empty() => {
            map.insert(va, v);
        }
        _ => {
            map.remove(&va);
        }
    }
}

fn set_nested_opt(
    map: &mut FxHashMap<u64, FxHashMap<String, String>>,
    func_va: u64,
    key: &str,
    val: Option<String>,
) {
    match val {
        Some(v) if !v.is_empty() => {
            map.entry(func_va).or_default().insert(key.to_string(), v);
        }
        _ => {
            if let Some(inner) = map.get_mut(&func_va) {
                inner.remove(key);
                if inner.is_empty() {
                    map.remove(&func_va);
                }
            }
        }
    }
}

/// Parses an architecture selector string into [`Architecture`].
pub fn parse_architecture(raw: &str) -> Result<Architecture, ToolError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "x86_64" | "x64" | "amd64" | "x86-64" => Ok(Architecture::X86_64),
        "x86" | "i386" | "i686" | "ia32" | "x86_32" => Ok(Architecture::X86),
        "aarch64" | "arm64" => Ok(Architecture::AArch64),
        "arm32" | "arm" | "armv7" | "thumb" => Ok(Architecture::Arm32),
        other => Err(ToolError::invalid_input(format!(
            "unsupported architecture '{other}'; expected one of: x86_64, x86, aarch64, arm32"
        ))),
    }
}

/// Initializes a session's `ProjectAnnotations` with the target's built-in `TypeDb`.
pub fn initial_annotations_for(
    binary_path: String,
    default_types: &TypeDb,
    format: BinaryFormat,
    is_64bit: bool,
) -> ProjectAnnotations {
    let mut ann = ProjectAnnotations {
        binary_path,
        ..Default::default()
    };
    let mut tdb = if default_types.all_entries().is_empty() {
        let is_llp64 = matches!(format, BinaryFormat::Pe64 | BinaryFormat::Pe32);
        TypeDb::with_standard_types_for_target(is_64bit, is_llp64)
    } else {
        default_types.clone()
    };
    tdb.rebuild_index();
    ann.types_db = tdb;
    ann
}

#[derive(Debug)]
struct SessionTable {
    sessions: BTreeMap<String, Arc<RwLock<Session>>>,
    active_id: Option<String>,
    next_seq: u64,
    max_sessions: usize,
}

/// Thread-safe multi-session registry.
///
/// Lock discipline: `SessionTable` is only held for microsecond map lookups/insertions,
/// NEVER during `analyze_binary`, disassembly, decompilation, search, or diffing.
#[derive(Debug)]
pub struct SessionManager {
    table: RwLock<SessionTable>,
}

impl SessionManager {
    pub fn new(max_sessions: usize) -> Self {
        Self {
            table: RwLock::new(SessionTable {
                sessions: BTreeMap::new(),
                active_id: None,
                next_seq: 1,
                max_sessions: max_sessions.clamp(MIN_MAX_SESSIONS, MAX_MAX_SESSIONS),
            }),
        }
    }

    pub fn max_sessions(&self) -> usize {
        self.table
            .read()
            .map(|t| t.max_sessions)
            .unwrap_or(MIN_MAX_SESSIONS)
    }

    pub fn count(&self) -> usize {
        self.table.read().map(|t| t.sessions.len()).unwrap_or(0)
    }

    pub fn active_id(&self) -> Option<String> {
        self.table.read().ok().and_then(|t| t.active_id.clone())
    }

    pub fn list_ids(&self) -> Vec<String> {
        self.table
            .read()
            .map(|t| t.sessions.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Returns `(active_id, max_sessions, summaries)` without holding the outer lock across reads.
    pub fn list_summaries(&self) -> (Option<String>, usize, Vec<Value>) {
        let (active_id, max_sessions, handles) = {
            let t = self.table.read().expect("session table poisoned");
            (
                t.active_id.clone(),
                t.max_sessions,
                t.sessions
                    .iter()
                    .map(|(k, v)| (k.clone(), Arc::clone(v)))
                    .collect::<Vec<_>>(),
            )
        };

        let mut summaries = Vec::with_capacity(handles.len());
        for (id, arc) in handles {
            if let Ok(sess) = arc.read() {
                let is_active = active_id.as_deref() == Some(id.as_str());
                summaries.push(sess.summary_json(is_active));
            }
        }
        (active_id, max_sessions, summaries)
    }

    /// Pre-checks slot availability and optional explicit slug uniqueness before expensive loading.
    pub fn check_can_open(&self, requested_id: Option<&str>) -> Result<(), ToolError> {
        if let Some(slug) = requested_id {
            validate_session_slug(slug)?;
        }
        let t = self.table.read().map_err(|_| ToolError::internal("session table lock poisoned"))?;
        if t.sessions.len() >= t.max_sessions {
            return Err(ToolError::session_limit(t.max_sessions));
        }
        if let Some(slug) = requested_id
            && t.sessions.contains_key(slug)
        {
            return Err(ToolError::invalid_input(format!(
                "session_id '{slug}' is already in use"
            )));
        }
        Ok(())
    }

    /// Inserts a fully analyzed session into the registry and makes it the active session.
    pub fn insert_session(
        &self,
        requested_id: Option<&str>,
        original_image: Arc<BinaryImage>,
        analysis: Arc<AnalysisResult>,
        mut annotations: ProjectAnnotations,
        source_path: Option<PathBuf>,
        project_path: Option<PathBuf>,
    ) -> Result<Arc<RwLock<Session>>, ToolError> {
        if let Some(slug) = requested_id {
            validate_session_slug(slug)?;
        }
        annotations.types_db.rebuild_index();

        let mut t = self
            .table
            .write()
            .map_err(|_| ToolError::internal("session table lock poisoned"))?;
        if t.sessions.len() >= t.max_sessions {
            return Err(ToolError::session_limit(t.max_sessions));
        }

        let id = match requested_id {
            Some(slug) => {
                if t.sessions.contains_key(slug) {
                    return Err(ToolError::invalid_input(format!(
                        "session_id '{slug}' is already in use"
                    )));
                }
                slug.to_string()
            }
            None => loop {
                let seq = t.next_seq;
                t.next_seq = t.next_seq.saturating_add(1);
                let cand = format!("s{seq}");
                if !t.sessions.contains_key(&cand) {
                    break cand;
                }
            },
        };

        let sess = Arc::new(RwLock::new(Session {
            id: id.clone(),
            opened_unix: now_unix_secs(),
            original_image,
            analysis,
            annotations,
            source_path,
            project_path,
            dirty: false,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            decompile_cache: LruDecompileCache::new(DEFAULT_DECOMPILE_CACHE_CAPACITY),
        }));
        t.sessions.insert(id.clone(), Arc::clone(&sess));
        t.active_id = Some(id);
        Ok(sess)
    }

    /// Resolves `session_id` (`None` or `Some("active")` maps to the active session).
    pub fn get(&self, id: Option<&str>) -> Result<Arc<RwLock<Session>>, ToolError> {
        let t = self
            .table
            .read()
            .map_err(|_| ToolError::internal("session table lock poisoned"))?;
        let target_id = match id {
            None => t.active_id.as_deref().ok_or_else(|| {
                ToolError::session_not_found("no active session is open")
            })?,
            Some(raw) if raw.eq_ignore_ascii_case("active") => {
                t.active_id.as_deref().ok_or_else(|| {
                    ToolError::session_not_found("no active session is open")
                })?
            }
            Some(raw) => raw,
        };
        t.sessions
            .get(target_id)
            .cloned()
            .ok_or_else(|| ToolError::session_not_found(format!("session '{target_id}' not found")))
    }

    /// Switches the active session pointer to `id` and returns its handle.
    pub fn select(&self, id: &str) -> Result<Arc<RwLock<Session>>, ToolError> {
        let mut t = self
            .table
            .write()
            .map_err(|_| ToolError::internal("session table lock poisoned"))?;
        let handle = t
            .sessions
            .get(id)
            .cloned()
            .ok_or_else(|| ToolError::session_not_found(format!("session '{id}' not found")))?;
        t.active_id = Some(id.to_string());
        Ok(handle)
    }

    /// Closes one session (`id` or active if `None`) or every open session (`all == true`).
    pub fn close(
        &self,
        id: Option<&str>,
        all: bool,
    ) -> Result<(Vec<String>, Option<String>), ToolError> {
        let mut t = self
            .table
            .write()
            .map_err(|_| ToolError::internal("session table lock poisoned"))?;
        if all {
            let closed: Vec<String> = t.sessions.keys().cloned().collect();
            t.sessions.clear();
            t.active_id = None;
            return Ok((closed, None));
        }

        let target = match id {
            Some(s) if !s.eq_ignore_ascii_case("active") => s.to_string(),
            _ => t
                .active_id
                .clone()
                .ok_or_else(|| ToolError::session_not_found("no active session to close"))?,
        };
        if t.sessions.remove(&target).is_none() {
            return Err(ToolError::session_not_found(format!(
                "session '{target}' not found"
            )));
        }
        if t.active_id.as_deref() == Some(target.as_str()) {
            t.active_id = t.sessions.keys().next_back().cloned();
        }
        Ok((vec![target], t.active_id.clone()))
    }

    /// Loads and analyzes a binary file on disk completely OUTSIDE the session table lock.
    pub fn open_binary_file(
        &self,
        path: &Path,
        requested_id: Option<&str>,
        format_raw: bool,
        arch: Option<Architecture>,
        base_va: Option<u64>,
        project_path: Option<&Path>,
    ) -> Result<Arc<RwLock<Session>>, ToolError> {
        self.check_can_open(requested_id)?;

        let image = if format_raw {
            let a = arch.ok_or_else(|| {
                ToolError::invalid_params("parameter 'arch' is required when format='raw'")
            })?;
            load_raw_binary(path, a, base_va.unwrap_or(0))
                .map_err(|e| ToolError::analysis(format!("failed to load raw binary: {e}")))?
        } else {
            load_binary(path)
                .map_err(|e| ToolError::analysis(format!("failed to parse binary: {e}")))?
        };
        let original_image = Arc::new(image);
        let analysis = analyze_binary(Arc::clone(&original_image), None)
            .map_err(|e| ToolError::analysis(format!("binary analysis failed: {e}")))?;

        let mut annotations = initial_annotations_for(
            path.to_string_lossy().into_owned(),
            &analysis.default_types,
            original_image.format,
            original_image.is_64bit,
        );
        let mut analysis_arc = Arc::new(analysis);
        let mut loaded_project_path = None;

        if let Some(proj_path) = project_path {
            let loaded = load_project(proj_path)
                .map_err(|e| ToolError::parse_error(format!("failed to load project: {e}")))?;
            let mut merged_types = analysis_arc.default_types.clone();
            merged_types.rebuild_index();
            merged_types.merge_from(&loaded.types_db);
            merged_types.rebuild_index();
            annotations = loaded;
            annotations.types_db = merged_types;
            if annotations.binary_path.is_empty() {
                annotations.binary_path = path.to_string_lossy().into_owned();
            }
            if !annotations.patches.is_empty() {
                let mut a = (*analysis_arc).clone();
                a.image = Arc::clone(&original_image);
                reanalyze_after_patches(&mut a, &annotations.patches)
                    .map_err(|e| ToolError::patch(format!("failed applying project patches: {e}")))?;
                analysis_arc = Arc::new(a);
            }
            loaded_project_path = Some(proj_path.to_path_buf());
        }

        self.insert_session(
            requested_id,
            original_image,
            analysis_arc,
            annotations,
            Some(path.to_path_buf()),
            loaded_project_path,
        )
    }

    /// Loads and analyzes an in-memory byte slice completely OUTSIDE the session table lock.
    pub fn open_binary_bytes(
        &self,
        name: &str,
        bytes: Vec<u8>,
        requested_id: Option<&str>,
        format_raw: bool,
        arch: Option<Architecture>,
        base_va: Option<u64>,
    ) -> Result<Arc<RwLock<Session>>, ToolError> {
        self.check_can_open(requested_id)?;
        if bytes.is_empty() {
            return Err(ToolError::invalid_input("binary data must not be empty"));
        }

        let image = if format_raw {
            let a = arch.ok_or_else(|| {
                ToolError::invalid_params("parameter 'arch' is required when format='raw'")
            })?;
            load_raw_bytes(name, bytes, a, base_va.unwrap_or(0))
        } else {
            load_binary_from_bytes(name, bytes)
                .map_err(|e| ToolError::analysis(format!("failed to parse binary bytes: {e}")))?
        };
        let original_image = Arc::new(image);
        let analysis = analyze_binary(Arc::clone(&original_image), None)
            .map_err(|e| ToolError::analysis(format!("binary analysis failed: {e}")))?;
        let annotations = initial_annotations_for(
            name.to_string(),
            &analysis.default_types,
            original_image.format,
            original_image.is_64bit,
        );

        self.insert_session(
            requested_id,
            original_image,
            Arc::new(analysis),
            annotations,
            None,
            None,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_session_lifecycle_address_resolver_and_undo_redo() {
        // x86_64: mov eax, 42; ret
        let code = vec![0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3];
        let mgr = SessionManager::new(2);
        let s1 = mgr
            .open_binary_bytes("tiny.bin", code.clone(), None, true, Some(Architecture::X86_64), Some(0x1000))
            .unwrap();
        assert_eq!(mgr.count(), 1);
        assert_eq!(mgr.active_id().as_deref(), Some("s1"));

        {
            let mut sess = s1.write().unwrap();
            assert_eq!(sess.resolve_address(&json!(0x1000)).unwrap(), 0x1000);
            assert_eq!(sess.resolve_address_str("0x1000").unwrap(), 0x1000);
            assert_eq!(sess.resolve_address_str("1000h").unwrap(), 0x1000);
            assert_eq!(sess.resolve_address_str("4096").unwrap(), 0x1000);
            assert_eq!(sess.resolve_address_str("off:0x5").unwrap(), 0x1005);

            // Rename + undo + redo
            sess.annotations.renames.insert(0x1000, "answer_fn".into());
            sess.push_undo(SessionUndoEntry::Rename {
                va: 0x1000,
                prev: None,
                next: Some("answer_fn".into()),
            });
            assert_eq!(sess.resolve_address_str("answer_fn").unwrap(), 0x1000);
            assert_eq!(sess.resolve_address_str("ANSWER_FN").unwrap(), 0x1000);
            assert!(sess.resolve_address_str("answer_").is_err());

            let undone = sess.undo(1).unwrap();
            assert_eq!(undone.len(), 1);
            assert!(!sess.annotations.renames.contains_key(&0x1000));

            let redone = sess.redo(1).unwrap();
            assert_eq!(redone.len(), 1);
            assert_eq!(sess.annotations.renames.get(&0x1000).map(String::as_str), Some("answer_fn"));
        }

        let _s2 = mgr
            .open_binary_bytes("tiny2.bin", code.clone(), Some("custom-2"), true, Some(Architecture::X86_64), Some(0x2000))
            .unwrap();
        assert!(
            mgr.open_binary_bytes("tiny3.bin", code, None, true, Some(Architecture::X86_64), Some(0x3000))
                .is_err()
        );
        let (closed, active) = mgr.close(Some("custom-2"), false).unwrap();
        assert_eq!(closed, vec!["custom-2"]);
        assert_eq!(active.as_deref(), Some("s1"));
    }
}
