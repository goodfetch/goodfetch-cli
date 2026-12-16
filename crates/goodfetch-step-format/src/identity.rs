use std::collections::BTreeMap;
use std::sync::OnceLock;

use indexmap::IndexMap;
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::ast::{
    ActionTarget, ContextField, DeclaredField, ElementField, InterruptionRule, KeptFile,
    PageAction, PageActionKind, PageCheck, SignInStep, Step, StepCondition, StepListDocument,
};
use crate::validate::StepListIssue;

fn step_id_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| match Regex::new(r"^st_[0-9a-zA-Z_-]{1,64}$") {
        Ok(r) => r,
        Err(_) => unreachable!("static regex"),
    })
}

fn action_id_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| match Regex::new(r"^ac_[0-9a-zA-Z_-]{1,64}$") {
        Ok(r) => r,
        Err(_) => unreachable!("static regex"),
    })
}

fn field_id_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| match Regex::new(r"^fd_[0-9a-zA-Z_-]{1,64}$") {
        Ok(r) => r,
        Err(_) => unreachable!("static regex"),
    })
}

fn target_id_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| match Regex::new(r"^tg_[0-9a-zA-Z_-]{1,64}$") {
        Ok(r) => r,
        Err(_) => unreachable!("static regex"),
    })
}

pub fn is_valid_step_id(id: &str) -> bool {
    step_id_regex().is_match(id)
}

pub fn is_valid_action_id(id: &str) -> bool {
    action_id_regex().is_match(id)
}

pub fn is_valid_field_id(id: &str) -> bool {
    field_id_regex().is_match(id)
}

pub fn is_valid_target_id(id: &str) -> bool {
    target_id_regex().is_match(id)
}

/// Role of an `ActionTarget` owned by an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionTargetRole {
    Target,
    OnlyIf,
}

/// Role of an `ActionTarget` owned directly by a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepTargetRole {
    OnlyIf,
    WhenShows,
    SignInCheck,
    File,
}

/// Owning entity of a `target_id` (`tg_*`) inside `steps.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TargetOwner {
    Field {
        step_id: String,
        field_id: String,
        dataset: String,
        field_name: String,
    },
    Action {
        step_id: String,
        action_id: String,
        role: ActionTargetRole,
    },
    Step {
        step_id: String,
        role: StepTargetRole,
    },
}

impl TargetOwner {
    pub fn step_id(&self) -> &str {
        match self {
            Self::Field { step_id, .. }
            | Self::Action { step_id, .. }
            | Self::Step { step_id, .. } => step_id,
        }
    }

    pub fn field_name(&self) -> Option<&str> {
        match self {
            Self::Field { field_name, .. } => Some(field_name.as_str()),
            Self::Action { .. } | Self::Step { .. } => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedStep {
    pub index: usize,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedAction {
    pub step_id: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedField {
    pub step_id: String,
    pub dataset: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
}

/// Complete cross-document identity index linking every step, action, field, and target.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepListIdentityIndex {
    pub steps: BTreeMap<String, IndexedStep>,
    pub actions: BTreeMap<String, IndexedAction>,
    pub fields: BTreeMap<String, IndexedField>,
    pub targets: BTreeMap<String, TargetOwner>,
    pub issues: Vec<StepListIssue>,
}

fn register_target(
    target_id: &str,
    path: Vec<String>,
    owner: TargetOwner,
    targets: &mut BTreeMap<String, TargetOwner>,
    issues: &mut Vec<StepListIssue>,
) -> Option<String> {
    if !is_valid_target_id(target_id) {
        let mut p = path;
        p.push("target_id".to_owned());
        issues.push(StepListIssue::new(
            p,
            "Every elementField and actionTarget requires a valid target_id (tg_*).",
        ));
        return None;
    }
    if targets.contains_key(target_id) {
        let mut p = path;
        p.push("target_id".to_owned());
        issues.push(StepListIssue::new(
            p,
            format!("Duplicate target_id \"{target_id}\": every target identity must be unique."),
        ));
        return Some(target_id.to_owned());
    }
    targets.insert(target_id.to_owned(), owner);
    Some(target_id.to_owned())
}

fn index_action_list(
    actions_slice: &[PageAction],
    base_path: &[String],
    step_id: &str,
    index: &mut StepListIdentityIndex,
) {
    for (idx, action) in actions_slice.iter().enumerate() {
        let mut action_path = base_path.to_vec();
        action_path.push(idx.to_string());

        if !is_valid_action_id(&action.id) {
            let mut p = action_path.clone();
            p.push("id".to_owned());
            index.issues.push(StepListIssue::new(
                p,
                "Every action requires a valid stable id (ac_*).",
            ));
            continue;
        }
        if index.actions.contains_key(&action.id) {
            let mut p = action_path.clone();
            p.push("id".to_owned());
            index.issues.push(StepListIssue::new(
                p,
                format!(
                    "Duplicate action id \"{}\": every action identity must be unique.",
                    action.id
                ),
            ));
        }

        let primary_target_id = if let Some(target) = action.target() {
            let mut p = action_path.clone();
            p.push("target".to_owned());
            register_target(
                &target.target_id,
                p,
                TargetOwner::Action {
                    step_id: step_id.to_owned(),
                    action_id: action.id.clone(),
                    role: ActionTargetRole::Target,
                },
                &mut index.targets,
                &mut index.issues,
            )
        } else {
            None
        };

        if let Some(cond) = &action.only_if
            && let Some(target) = condition_target(cond)
        {
            let mut p = action_path.clone();
            p.push("only_if".to_owned());
            p.push("target".to_owned());
            register_target(
                &target.target_id,
                p,
                TargetOwner::Action {
                    step_id: step_id.to_owned(),
                    action_id: action.id.clone(),
                    role: ActionTargetRole::OnlyIf,
                },
                &mut index.targets,
                &mut index.issues,
            );
        }

        index
            .actions
            .entry(action.id.clone())
            .or_insert_with(|| IndexedAction {
                step_id: step_id.to_owned(),
                kind: action.kind_name().to_owned(),
                target_id: primary_target_id,
            });
    }
}

fn condition_target(cond: &StepCondition) -> Option<&ActionTarget> {
    match cond {
        StepCondition::There { target } | StepCondition::Visible { target } => Some(target),
        StepCondition::TextContains { target, .. } => target.as_ref(),
        StepCondition::UrlMatches { .. } | StepCondition::SignedIn {} => None,
    }
}

/// Builds the complete `StepListIdentityIndex` for a parsed `StepListDocument`, detecting
/// invalid or duplicate `st_*`, `ac_*`, `fd_*`, and `tg_*` identifiers across the document.
pub fn step_list_identity_index(doc: &StepListDocument) -> StepListIdentityIndex {
    let mut index = StepListIdentityIndex::default();

    for (step_idx, step) in doc.steps.iter().enumerate() {
        let step_base = vec!["steps".to_owned(), step_idx.to_string()];

        if !is_valid_step_id(&step.id) {
            let mut p = step_base.clone();
            p.push("id".to_owned());
            index.issues.push(StepListIssue::new(
                p,
                "Every step requires a valid stable id (st_*).",
            ));
            continue;
        }
        if index.steps.contains_key(&step.id) {
            let mut p = step_base.clone();
            p.push("id".to_owned());
            index.issues.push(StepListIssue::new(
                p,
                format!(
                    "Duplicate step id \"{}\": every step identity must be unique.",
                    step.id
                ),
            ));
        } else {
            index.steps.insert(
                step.id.clone(),
                IndexedStep {
                    index: step_idx,
                    name: step.name.clone(),
                },
            );
        }

        if let Some(actions) = &step.actions {
            let mut p = step_base.clone();
            p.push("do".to_owned());
            index_action_list(actions, &p, &step.id, &mut index);
        }

        if let Some(cond) = &step.only_if
            && let Some(target) = condition_target(cond)
        {
            let mut p = step_base.clone();
            p.push("only_if".to_owned());
            p.push("target".to_owned());
            register_target(
                &target.target_id,
                p,
                TargetOwner::Step {
                    step_id: step.id.clone(),
                    role: StepTargetRole::OnlyIf,
                },
                &mut index.targets,
                &mut index.issues,
            );
        }

        if let Some(rules) = &step.when_shows {
            for (rule_idx, rule) in rules.iter().enumerate() {
                let mut shows_p = step_base.clone();
                shows_p.push("when_shows".to_owned());
                shows_p.push(rule_idx.to_string());
                shows_p.push("shows".to_owned());
                register_target(
                    &rule.shows.target_id,
                    shows_p,
                    TargetOwner::Step {
                        step_id: step.id.clone(),
                        role: StepTargetRole::WhenShows,
                    },
                    &mut index.targets,
                    &mut index.issues,
                );

                let mut do_p = step_base.clone();
                do_p.push("when_shows".to_owned());
                do_p.push(rule_idx.to_string());
                do_p.push("do".to_owned());
                index_action_list(&rule.actions, &do_p, &step.id, &mut index);
            }
        }

        if let Some(sign_in) = &step.sign_in
            && let Some(check) = &sign_in.check
        {
            let mut p = step_base.clone();
            p.push("sign_in".to_owned());
            p.push("check".to_owned());
            p.push("target".to_owned());
            register_target(
                &check.target.target_id,
                p,
                TargetOwner::Step {
                    step_id: step.id.clone(),
                    role: StepTargetRole::SignInCheck,
                },
                &mut index.targets,
                &mut index.issues,
            );
        }

        if let Some(files) = &step.files {
            for (file_idx, file) in files.iter().enumerate() {
                if let KeptFile::Screenshot {
                    of: Some(target), ..
                } = file
                {
                    let mut p = step_base.clone();
                    p.push("files".to_owned());
                    p.push(file_idx.to_string());
                    p.push("of".to_owned());
                    register_target(
                        &target.target_id,
                        p,
                        TargetOwner::Step {
                            step_id: step.id.clone(),
                            role: StepTargetRole::File,
                        },
                        &mut index.targets,
                        &mut index.issues,
                    );
                }
            }
        }

        if let Some(extracts) = &step.extract {
            for (extract_idx, extract) in extracts.iter().enumerate() {
                let Some(fields) = &extract.fields else {
                    continue;
                };
                for (field_name, field) in fields {
                    let mut field_path = step_base.clone();
                    field_path.push("extract".to_owned());
                    field_path.push(extract_idx.to_string());
                    field_path.push("fields".to_owned());
                    field_path.push(field_name.clone());

                    let fid = field.id();
                    if !is_valid_field_id(fid) {
                        let mut p = field_path.clone();
                        p.push("id".to_owned());
                        index.issues.push(StepListIssue::new(
                            p,
                            format!("Field \"{field_name}\" requires a valid stable id (fd_*)."),
                        ));
                        continue;
                    }
                    if index.fields.contains_key(fid) {
                        let mut p = field_path.clone();
                        p.push("id".to_owned());
                        index.issues.push(StepListIssue::new(
                            p,
                            format!(
                                "Duplicate field id \"{fid}\": every field identity must be unique."
                            ),
                        ));
                    }

                    let target_id = match field {
                        DeclaredField::Element(ef) => register_target(
                            &ef.target_id,
                            field_path.clone(),
                            TargetOwner::Field {
                                step_id: step.id.clone(),
                                field_id: fid.to_owned(),
                                dataset: extract.dataset.clone(),
                                field_name: field_name.clone(),
                            },
                            &mut index.targets,
                            &mut index.issues,
                        ),
                        DeclaredField::Context(_) => None,
                    };

                    index
                        .fields
                        .entry(fid.to_owned())
                        .or_insert_with(|| IndexedField {
                            step_id: step.id.clone(),
                            dataset: extract.dataset.clone(),
                            name: field_name.clone(),
                            target_id,
                        });
                }
            }
        }
    }

    index
}

/// Factory for minting fresh non-positional `st_*`, `ac_*`, `fd_*`, and `tg_*` IDs.
pub trait StepListIdFactory {
    fn step(&mut self) -> String;
    fn action(&mut self) -> String;
    fn field(&mut self) -> String;
    fn target(&mut self) -> String;
}

/// Deterministic sequential ID factory for imports, tests, and reproducible clones.
#[derive(Debug, Clone)]
pub struct SequentialStepListIds {
    prefix: String,
    steps: u64,
    actions: u64,
    fields: u64,
    targets: u64,
}

impl SequentialStepListIds {
    pub fn new(prefix: impl Into<String>) -> Self {
        Self {
            prefix: prefix.into(),
            steps: 0,
            actions: 0,
            fields: 0,
            targets: 0,
        }
    }

    fn format_id(&self, kind: &str, count: u64) -> String {
        if self.prefix.is_empty() {
            format!("{kind}_{count}")
        } else {
            format!("{kind}_{}_{count}", self.prefix)
        }
    }
}

impl Default for SequentialStepListIds {
    fn default() -> Self {
        Self::new("")
    }
}

impl StepListIdFactory for SequentialStepListIds {
    fn step(&mut self) -> String {
        self.steps += 1;
        self.format_id("st", self.steps)
    }

    fn action(&mut self) -> String {
        self.actions += 1;
        self.format_id("ac", self.actions)
    }

    fn field(&mut self) -> String {
        self.fields += 1;
        self.format_id("fd", self.fields)
    }

    fn target(&mut self) -> String {
        self.targets += 1;
        self.format_id("tg", self.targets)
    }
}

/// Clones an `ActionTarget` with a fresh non-positional `target_id` while preserving its fingerprint.
pub fn clone_target_with_fresh_ids(
    target: &ActionTarget,
    ids: &mut dyn StepListIdFactory,
) -> ActionTarget {
    let mut copy = target.clone();
    copy.target_id = ids.target();
    copy
}

fn clone_condition_with_fresh_ids(
    cond: &StepCondition,
    ids: &mut dyn StepListIdFactory,
) -> StepCondition {
    match cond {
        StepCondition::There { target } => StepCondition::There {
            target: clone_target_with_fresh_ids(target, ids),
        },
        StepCondition::Visible { target } => StepCondition::Visible {
            target: clone_target_with_fresh_ids(target, ids),
        },
        StepCondition::TextContains { target, text } => StepCondition::TextContains {
            target: target.as_ref().map(|t| clone_target_with_fresh_ids(t, ids)),
            text: text.clone(),
        },
        StepCondition::UrlMatches { matches } => StepCondition::UrlMatches {
            matches: matches.clone(),
        },
        StepCondition::SignedIn {} => StepCondition::SignedIn {},
    }
}

/// Clones a `PageAction` with fresh non-positional `id` and `target_id`s.
pub fn clone_action_with_fresh_ids(
    action: &PageAction,
    ids: &mut dyn StepListIdFactory,
) -> PageAction {
    let id = ids.action();
    let kind = match &action.kind {
        PageActionKind::Go { url, input } => PageActionKind::Go {
            url: url.clone(),
            input: input.clone(),
        },
        PageActionKind::SwitchTab { to } => PageActionKind::SwitchTab { to: *to },
        PageActionKind::Click { target } => PageActionKind::Click {
            target: clone_target_with_fresh_ids(target, ids),
        },
        PageActionKind::Fill {
            target,
            value,
            input,
        } => PageActionKind::Fill {
            target: clone_target_with_fresh_ids(target, ids),
            value: value.clone(),
            input: input.clone(),
        },
        PageActionKind::Choose {
            target,
            option,
            input,
        } => PageActionKind::Choose {
            target: clone_target_with_fresh_ids(target, ids),
            option: option.clone(),
            input: input.clone(),
        },
        PageActionKind::Hover { target } => PageActionKind::Hover {
            target: clone_target_with_fresh_ids(target, ids),
        },
        PageActionKind::Press { key, target } => PageActionKind::Press {
            key: key.clone(),
            target: target.as_ref().map(|t| clone_target_with_fresh_ids(t, ids)),
        },
        PageActionKind::Check { target, checked } => PageActionKind::Check {
            target: clone_target_with_fresh_ids(target, ids),
            checked: *checked,
        },
        PageActionKind::Upload { target, file } => PageActionKind::Upload {
            target: clone_target_with_fresh_ids(target, ids),
            file: file.clone(),
        },
        PageActionKind::Download { target, name } => PageActionKind::Download {
            target: clone_target_with_fresh_ids(target, ids),
            name: name.clone(),
        },
        PageActionKind::Dialog {
            answer,
            text,
            input,
        } => PageActionKind::Dialog {
            answer: *answer,
            text: text.clone(),
            input: input.clone(),
        },
        PageActionKind::WaitForElement { target, state } => PageActionKind::WaitForElement {
            target: clone_target_with_fresh_ids(target, ids),
            state: *state,
        },
        PageActionKind::WaitForUrl { matches } => PageActionKind::WaitForUrl {
            matches: matches.clone(),
        },
        PageActionKind::WaitForResponse { matches } => PageActionKind::WaitForResponse {
            matches: matches.clone(),
        },
        PageActionKind::Expect { target, contains } => PageActionKind::Expect {
            target: clone_target_with_fresh_ids(target, ids),
            contains: contains.clone(),
        },
        PageActionKind::Ask { question } => PageActionKind::Ask {
            question: question.clone(),
        },
    };
    let only_if = action
        .only_if
        .as_ref()
        .map(|c| clone_condition_with_fresh_ids(c, ids));
    PageAction {
        id,
        kind,
        only_if,
        on_error: action.on_error.clone(),
        effect: action.effect,
    }
}

/// Clones a `DeclaredField` with fresh `id` (and fresh `target_id` for `ElementField`),
/// preserving its `TargetFingerprint`.
pub fn clone_field_with_fresh_ids(
    field: &DeclaredField,
    ids: &mut dyn StepListIdFactory,
) -> DeclaredField {
    match field {
        DeclaredField::Element(ef) => {
            let mut copy: ElementField = ef.clone();
            copy.id = ids.field();
            copy.target_id = ids.target();
            DeclaredField::Element(copy)
        }
        DeclaredField::Context(cf) => {
            let mut copy: ContextField = cf.clone();
            copy.id = ids.field();
            DeclaredField::Context(copy)
        }
    }
}

/// Clones a `Step` with fresh non-positional `st_*`, `ac_*`, `fd_*`, and `tg_*` identities
/// while preserving step/field names and stored `TargetFingerprint`s.
pub fn clone_step_with_fresh_ids(step: &Step, ids: &mut dyn StepListIdFactory) -> Step {
    let mut copy = step.clone();
    copy.id = ids.step();
    if let Some(actions) = &step.actions {
        copy.actions = Some(
            actions
                .iter()
                .map(|a| clone_action_with_fresh_ids(a, ids))
                .collect(),
        );
    }
    if let Some(cond) = &step.only_if {
        copy.only_if = Some(clone_condition_with_fresh_ids(cond, ids));
    }
    if let Some(rules) = &step.when_shows {
        copy.when_shows = Some(
            rules
                .iter()
                .map(|r| InterruptionRule {
                    shows: clone_target_with_fresh_ids(&r.shows, ids),
                    actions: r
                        .actions
                        .iter()
                        .map(|a| clone_action_with_fresh_ids(a, ids))
                        .collect(),
                })
                .collect(),
        );
    }
    if let Some(sign_in) = &step.sign_in {
        copy.sign_in = Some(SignInStep {
            page: sign_in.page.clone(),
            check: sign_in.check.as_ref().map(|c| PageCheck {
                target: clone_target_with_fresh_ids(&c.target, ids),
                contains: c.contains.clone(),
            }),
            keep: sign_in.keep.clone(),
            codes: sign_in.codes.clone(),
        });
    }
    if let Some(files) = &step.files {
        copy.files = Some(
            files
                .iter()
                .map(|f| match f {
                    KeptFile::Screenshot { name, of } => KeptFile::Screenshot {
                        name: name.clone(),
                        of: of.as_ref().map(|t| clone_target_with_fresh_ids(t, ids)),
                    },
                    KeptFile::Pdf { name } => KeptFile::Pdf { name: name.clone() },
                    KeptFile::Download { name } => KeptFile::Download { name: name.clone() },
                })
                .collect(),
        );
    }
    if let Some(extracts) = &step.extract {
        copy.extract = Some(
            extracts
                .iter()
                .map(|e| {
                    let mut next = e.clone();
                    if let Some(fields) = &e.fields {
                        let mut fresh_fields = IndexMap::with_capacity(fields.len());
                        for (name, field) in fields {
                            fresh_fields
                                .insert(name.clone(), clone_field_with_fresh_ids(field, ids));
                        }
                        next.fields = Some(fresh_fields);
                    }
                    next
                })
                .collect(),
        );
    }
    copy
}
