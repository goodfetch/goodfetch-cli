use serde::{Deserialize, Serialize};

use crate::ast::{
    ActionTarget, ContextFieldKind, DeclaredField, FieldRead, KeptFile, Locator, PageAction,
    PageActionKind, Step, StepCondition, StepListDocument, WaitElementState,
};

/// Every construct valid in `steps.json` (`format = "1"`) ASTs but classified as not runnable in
/// v1 (avoiding page JS injection).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum V1UnmappedConstruct {
    RoleLocator,
    Frames,
    Hover,
    Choose,
    Check,
    Upload,
    WaitEnabled,
    FilesCapture,
    HtmlRead,
    LiveExpect,
    RuntimeAiField,
    ContextDataField,
}

impl V1UnmappedConstruct {
    pub const ALL: [Self; 12] = [
        Self::RoleLocator,
        Self::Frames,
        Self::Hover,
        Self::Choose,
        Self::Check,
        Self::Upload,
        Self::WaitEnabled,
        Self::FilesCapture,
        Self::HtmlRead,
        Self::LiveExpect,
        Self::RuntimeAiField,
        Self::ContextDataField,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RoleLocator => "role_locator",
            Self::Frames => "frames",
            Self::Hover => "hover",
            Self::Choose => "choose",
            Self::Check => "check",
            Self::Upload => "upload",
            Self::WaitEnabled => "wait_enabled",
            Self::FilesCapture => "files_capture",
            Self::HtmlRead => "html_read",
            Self::LiveExpect => "live_expect",
            Self::RuntimeAiField => "runtime_ai_field",
            Self::ContextDataField => "context_data_field",
        }
    }
}

/// One structured v1-unmapped finding with exact location and diagnostic message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct V1UnmappedFinding {
    pub construct: V1UnmappedConstruct,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_name: Option<String>,
    pub path: Vec<String>,
    pub message: String,
}

/// Summary of whether a step or step-list document is runnable in v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StepListV1Classification {
    pub runnable_in_v1: bool,
    pub unmapped: Vec<V1UnmappedFinding>,
}

fn classify_target(
    frames: &[Locator],
    ladder: &[Locator],
    item_locator: Option<&Locator>,
    step_id: &str,
    step_name: &str,
    base_path: &[String],
    findings: &mut Vec<V1UnmappedFinding>,
) {
    if !frames.is_empty() {
        let mut p = base_path.to_vec();
        p.push("frames".to_owned());
        findings.push(V1UnmappedFinding {
            construct: V1UnmappedConstruct::Frames,
            step_id: Some(step_id.to_owned()),
            step_name: Some(step_name.to_owned()),
            path: p,
            message: "Frame paths (frames) are valid in steps.json but not runnable in v1."
                .to_owned(),
        });
    }
    for (idx, rung) in ladder.iter().enumerate() {
        if matches!(rung, Locator::Role { .. }) {
            let mut p = base_path.to_vec();
            p.push("ladder".to_owned());
            p.push(idx.to_string());
            findings.push(V1UnmappedFinding {
                construct: V1UnmappedConstruct::RoleLocator,
                step_id: Some(step_id.to_owned()),
                step_name: Some(step_name.to_owned()),
                path: p,
                message: "Role locators are valid in steps.json but not runnable in v1.".to_owned(),
            });
        }
    }
    if let Some(Locator::Role { .. }) = item_locator {
        let mut p = base_path.to_vec();
        p.push("item".to_owned());
        p.push("locator".to_owned());
        findings.push(V1UnmappedFinding {
            construct: V1UnmappedConstruct::RoleLocator,
            step_id: Some(step_id.to_owned()),
            step_name: Some(step_name.to_owned()),
            path: p,
            message: "Role locators are valid in steps.json but not runnable in v1.".to_owned(),
        });
    }
}

fn classify_action_target(
    target: &ActionTarget,
    step_id: &str,
    step_name: &str,
    base_path: &[String],
    findings: &mut Vec<V1UnmappedFinding>,
) {
    classify_target(
        &target.frames,
        &target.ladder,
        target.item.as_ref().map(|i| &i.locator),
        step_id,
        step_name,
        base_path,
        findings,
    );
}

fn condition_target(cond: &StepCondition) -> Option<&ActionTarget> {
    match cond {
        StepCondition::There { target } | StepCondition::Visible { target } => Some(target),
        StepCondition::TextContains { target, .. } => target.as_ref(),
        StepCondition::UrlMatches { .. } | StepCondition::SignedIn {} => None,
    }
}

fn classify_actions(
    actions: &[PageAction],
    step_id: &str,
    step_name: &str,
    base_path: &[String],
    findings: &mut Vec<V1UnmappedFinding>,
) {
    for (idx, action) in actions.iter().enumerate() {
        let mut action_path = base_path.to_vec();
        action_path.push(idx.to_string());

        match &action.kind {
            PageActionKind::Hover { .. } => findings.push(V1UnmappedFinding {
                construct: V1UnmappedConstruct::Hover,
                step_id: Some(step_id.to_owned()),
                step_name: Some(step_name.to_owned()),
                path: action_path.clone(),
                message: "Hover actions are valid in steps.json but not runnable in v1.".to_owned(),
            }),
            PageActionKind::Choose { .. } => findings.push(V1UnmappedFinding {
                construct: V1UnmappedConstruct::Choose,
                step_id: Some(step_id.to_owned()),
                step_name: Some(step_name.to_owned()),
                path: action_path.clone(),
                message:
                    "Choose (select option) actions are valid in steps.json but not runnable in v1."
                        .to_owned(),
            }),
            PageActionKind::Check { .. } => findings.push(V1UnmappedFinding {
                construct: V1UnmappedConstruct::Check,
                step_id: Some(step_id.to_owned()),
                step_name: Some(step_name.to_owned()),
                path: action_path.clone(),
                message: "Check/uncheck actions are valid in steps.json but not runnable in v1."
                    .to_owned(),
            }),
            PageActionKind::Upload { .. } => findings.push(V1UnmappedFinding {
                construct: V1UnmappedConstruct::Upload,
                step_id: Some(step_id.to_owned()),
                step_name: Some(step_name.to_owned()),
                path: action_path.clone(),
                message: "Upload actions are valid in steps.json but not runnable in v1."
                    .to_owned(),
            }),
            PageActionKind::WaitForElement {
                state: WaitElementState::Enabled,
                ..
            } => {
                let mut p = action_path.clone();
                p.push("state".to_owned());
                findings.push(V1UnmappedFinding {
                    construct: V1UnmappedConstruct::WaitEnabled,
                    step_id: Some(step_id.to_owned()),
                    step_name: Some(step_name.to_owned()),
                    path: p,
                    message:
                        "Wait for element (\"enabled\") is valid in steps.json but not runnable in v1."
                            .to_owned(),
                });
            }
            PageActionKind::Expect { .. } => findings.push(V1UnmappedFinding {
                construct: V1UnmappedConstruct::LiveExpect,
                step_id: Some(step_id.to_owned()),
                step_name: Some(step_name.to_owned()),
                path: action_path.clone(),
                message: "Live expect checks are valid in steps.json but not runnable in v1."
                    .to_owned(),
            }),
            PageActionKind::Go { .. }
            | PageActionKind::SwitchTab { .. }
            | PageActionKind::Click { .. }
            | PageActionKind::Fill { .. }
            | PageActionKind::Press { .. }
            | PageActionKind::Download { .. }
            | PageActionKind::Dialog { .. }
            | PageActionKind::WaitForElement { .. }
            | PageActionKind::WaitForUrl { .. }
            | PageActionKind::WaitForResponse { .. }
            | PageActionKind::Ask { .. } => {}
        }

        if let Some(target) = action.target() {
            let mut p = action_path.clone();
            p.push("target".to_owned());
            classify_action_target(target, step_id, step_name, &p, findings);
        }

        if let Some(cond) = &action.only_if
            && let Some(target) = condition_target(cond)
        {
            let mut p = action_path.clone();
            p.push("only_if".to_owned());
            p.push("target".to_owned());
            classify_action_target(target, step_id, step_name, &p, findings);
        }
    }
}

/// Classifies all 12 v1-unmapped constructs inside a single step.
pub fn classify_step_v1(step: &Step, base_path: &[String]) -> StepListV1Classification {
    let mut findings = Vec::new();
    let step_id = step.id.as_str();
    let step_name = step.name.as_str();

    if let Some(actions) = &step.actions {
        let mut p = base_path.to_vec();
        p.push("do".to_owned());
        classify_actions(actions, step_id, step_name, &p, &mut findings);
    }

    if let Some(cond) = &step.only_if
        && let Some(target) = condition_target(cond)
    {
        let mut p = base_path.to_vec();
        p.push("only_if".to_owned());
        p.push("target".to_owned());
        classify_action_target(target, step_id, step_name, &p, &mut findings);
    }

    if let Some(rules) = &step.when_shows {
        for (idx, rule) in rules.iter().enumerate() {
            let mut shows_p = base_path.to_vec();
            shows_p.push("when_shows".to_owned());
            shows_p.push(idx.to_string());
            shows_p.push("shows".to_owned());
            classify_action_target(&rule.shows, step_id, step_name, &shows_p, &mut findings);

            let mut do_p = base_path.to_vec();
            do_p.push("when_shows".to_owned());
            do_p.push(idx.to_string());
            do_p.push("do".to_owned());
            classify_actions(&rule.actions, step_id, step_name, &do_p, &mut findings);
        }
    }

    if let Some(sign_in) = &step.sign_in
        && let Some(check) = &sign_in.check
    {
        let mut p = base_path.to_vec();
        p.push("sign_in".to_owned());
        p.push("check".to_owned());
        p.push("target".to_owned());
        classify_action_target(&check.target, step_id, step_name, &p, &mut findings);
    }

    if let Some(files) = &step.files {
        for (idx, file) in files.iter().enumerate() {
            let mut p = base_path.to_vec();
            p.push("files".to_owned());
            p.push(idx.to_string());
            match file {
                KeptFile::Screenshot { of, .. } => {
                    findings.push(V1UnmappedFinding {
                        construct: V1UnmappedConstruct::FilesCapture,
                        step_id: Some(step_id.to_owned()),
                        step_name: Some(step_name.to_owned()),
                        path: p.clone(),
                        message:
                            "Kept screenshot files are valid in steps.json but not runnable in v1."
                                .to_owned(),
                    });
                    if let Some(target) = of {
                        let mut of_p = p;
                        of_p.push("of".to_owned());
                        classify_action_target(target, step_id, step_name, &of_p, &mut findings);
                    }
                }
                KeptFile::Pdf { .. } => {
                    findings.push(V1UnmappedFinding {
                        construct: V1UnmappedConstruct::FilesCapture,
                        step_id: Some(step_id.to_owned()),
                        step_name: Some(step_name.to_owned()),
                        path: p,
                        message: "Kept pdf files are valid in steps.json but not runnable in v1."
                            .to_owned(),
                    });
                }
                KeptFile::Download { .. } => {}
            }
        }
    }

    if let Some(extracts) = &step.extract {
        for (extract_idx, extract) in extracts.iter().enumerate() {
            let Some(fields) = &extract.fields else {
                continue;
            };
            for (field_name, field) in fields {
                let mut field_path = base_path.to_vec();
                field_path.push("extract".to_owned());
                field_path.push(extract_idx.to_string());
                field_path.push("fields".to_owned());
                field_path.push(field_name.clone());

                match field {
                    DeclaredField::Context(cf) => match cf.kind {
                        ContextFieldKind::Url {} => {}
                        ContextFieldKind::Model { .. } => findings.push(V1UnmappedFinding {
                            construct: V1UnmappedConstruct::RuntimeAiField,
                            step_id: Some(step_id.to_owned()),
                            step_name: Some(step_name.to_owned()),
                            path: field_path,
                            message:
                                "Run-time AI fields are valid in steps.json but not runnable in v1."
                                    .to_owned(),
                        }),
                        ContextFieldKind::Data { .. } => findings.push(V1UnmappedFinding {
                            construct: V1UnmappedConstruct::ContextDataField,
                            step_id: Some(step_id.to_owned()),
                            step_name: Some(step_name.to_owned()),
                            path: field_path,
                            message:
                                "Page-data context fields are valid in steps.json but not runnable in v1."
                                    .to_owned(),
                        }),
                    },
                    DeclaredField::Element(ef) => {
                        classify_target(
                            &ef.frames,
                            &ef.ladder,
                            ef.item.as_ref().map(|i| &i.locator),
                            step_id,
                            step_name,
                            &field_path,
                            &mut findings,
                        );
                        if matches!(ef.read, FieldRead::Html {}) {
                            let mut read_p = field_path;
                            read_p.push("read".to_owned());
                            findings.push(V1UnmappedFinding {
                                construct: V1UnmappedConstruct::HtmlRead,
                                step_id: Some(step_id.to_owned()),
                                step_name: Some(step_name.to_owned()),
                                path: read_p,
                                message:
                                    "Reading inner HTML (\"html\") is valid in steps.json but not runnable in v1."
                                        .to_owned(),
                            });
                        }
                    }
                }
            }
        }
    }

    StepListV1Classification {
        runnable_in_v1: findings.is_empty(),
        unmapped: findings,
    }
}

/// Classifies all 12 v1-unmapped constructs across every step of a `StepListDocument`.
pub fn classify_step_list_v1(doc: &StepListDocument) -> StepListV1Classification {
    let mut unmapped = Vec::new();
    for (idx, step) in doc.steps.iter().enumerate() {
        let base = vec!["steps".to_owned(), idx.to_string()];
        unmapped.extend(classify_step_v1(step, &base).unmapped);
    }
    StepListV1Classification {
        runnable_in_v1: unmapped.is_empty(),
        unmapped,
    }
}
