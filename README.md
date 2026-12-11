# PurpleLoop | Project + Research Documentation

*Working research proposal • 21 November 2026*

# Part 1 — Project Documentation

## PurpleLoop: Autonomous, Verification-Driven Detection Engineering

## 1. Overview

PurpleLoop is a local-first detection-engineering research system that converts a researcher-authored behavior report or synthetic CTI brief into a candidate Sigma detection rule, then checks that rule against recorded Windows telemetry. The system links the scenario, expected behavior, observed event fields, generated rule version, replay outcome, alerts, and analyst review in a reproducible evidence record.

The workflow is designed to answer three questions together: (1) was the described behavior actually observable in the captured endpoint telemetry; (2) does the candidate rule detect the expected behavior when replayed; and (3) how many unique benign alerts does the same rule create on normal activity? A local language model proposes rules using retrieval-grounded context. Offline replay feedback can guide bounded revisions. Reviewed behavior-preserving variants are used to test robustness. Finally, the optimizer selects a rule portfolio under a predeclared false-alert budget and rule-count cap.

The main target is Windows endpoint telemetry collected through Sysmon and Windows Event Logs (EVTX). The project combines AI-assisted synthesis with deterministic parsing, field checks, offline replay, experiment tracking, and constrained portfolio selection. The intended output is not simply a rule generator; it is a repeatable, auditable detection-engineering workflow.

## 2. Problem & Objectives

### Problem

- CTI and behavior descriptions are written in narrative form, while detection systems need precise, schema-compatible event predicates.
- A syntactically valid Sigma rule may still depend on fields that are missing, null, differently typed, or not collected in the target environment.
- A rule can detect a lab-positive example but also trigger repeatedly on common benign user, administration, or maintenance activity.
- Rule generation systems may provide limited traceability between input evidence, retrieval context, rule revisions, and the exact events that caused an alert.
- Static rules may fail on meaning-preserving changes in process context or command formatting, while broad hardening can increase false alerts.
- A large set of individually plausible rules does not automatically produce a useful operational portfolio under analyst alert capacity constraints.

### Objectives

- **O1 — Run-linked evidence:** preserve immutable run identifiers and provenance from scenario input to alert and exported rule.
- **O2 — Observed-field profiling:** build field-presence, type, and non-null profiles from captured endpoint telemetry.
- **O3 — Retrieval-grounded synthesis:** generate structured Sigma candidates using approved scenario, field, and training-only rule context.
- **O4 — Executable verification:** parse, type-check, and replay candidate rules against recorded events.
- **O5 — Bounded repair and abstention:** revise candidates from missed positives, benign matches, or parse errors, with a strict revision limit and an explicit abstain path.
- **O6 — Robustness measurement:** evaluate frozen rules on reviewed, held-out, behavior-preserving recorded variations.
- **O7 — Budgeted rule selection:** maximize verified ATT&CK coverage under a unique-benign-alert budget and rule-count limit.
- **O8 — Reproducible local implementation:** run the pipeline locally with documented inputs, versions, hashes, and repeatable commands.
- **O9 — Comparative evaluation:** compare human-authored reference rules, direct one-shot LLM output, full PurpleLoop, ablations, and model/resource trade-offs.

## 3. AI/ML Integration

| AI/ML component | Role in PurpleLoop | Control / evaluation |
|-----------------|--------------------|----------------------|
| Local LLM synthesis | Proposes Sigma YAML and structured evidence references from the case brief and retrieved context. | Use a local model through Ollama; require schema-valid output; retain assumptions or abstain reason. |
| Retrieval-augmented generation (RAG) | Retrieves training-only examples, field dictionary entries, technique notes, and approved scenario material. | Store document IDs, retrieved passages, and exclusion logs; exclude test labels and near-duplicate test rules. |
| Replay-driven repair | Uses missed-positive event IDs, benign-match IDs, and parser errors to request a bounded revision. | Compare no-repair, judge-only, and replay-feedback arms; cap each repair arm at two revisions. |
| Robustness / quality scoring | Summarizes performance on reviewed behavior-preserving variants and benign fixtures. | Keep behavior-changing cases separately labeled; report raw counts and denominators. |
| Optional ML ranker | Tests whether simple static features and validation labels can rank candidate rule quality. | Compare logistic regression or Random Forest with simple ranking; report learning curves and uncertainty when data are small. |

> The LLM is not treated as the verifier. Deterministic parsers, field/type checks, replay engines, event identifiers, and frozen evaluation splits provide the primary verification evidence. Retrieved evidence gaps trigger a review flag or abstention rather than an invented field predicate.

## 4. Features & Automation

| Module | Feature | Expected output |
|--------|---------|-----------------|
| M1 Selector | Selects a scenario and applicable ATT&CK technique using observability and telemetry prerequisites. | Case manifest and coverage-gap record. |
| M2 Run Manager | Creates immutable run IDs, configuration hashes, stage status, retry, and resume behavior. | Repeatable run record; duplicate evidence is not double-counted. |
| M3 Emulation Adapter | Imports recordings from approved lab activity; automation begins at evidence ingestion. | Recorded activity reference and run manifest. |
| M4 Collector | Collects raw EVTX, source, timestamps, capture hash, and collector health. | Raw evidence manifest. |
| M5 Profiler | Normalizes event data and measures field types, presence, and non-null rate. | Canonical JSONL/Parquet and field profile. |
| M6 Retrieval | Retrieves scenario notes, training-only Sigma examples, field dictionary, and technique mappings. | Retrieval provenance and exclusion log. |
| M7 Synthesizer | Uses a local LLM to propose Sigma YAML with evidence references, assumptions, or abstention. | Versioned candidate rule. |
| M8 Validator | Runs pySigma parsing, field/type checks, Hayabusa replay, and expected-versus-observed event comparison. | Validation report and matched event IDs. |
| M9 Repair | Uses missed positives, benign matches, or parse errors to request bounded revisions. | Parent/child rule hashes, feedback, revision count, stop reason. |
| M10 Hardener | Tests reviewed recorded variants and benign formatting/schema fixtures. | Regression results; behavior-changing cases remain separate. |
| M11 Optimizer | Selects rules from a versioned candidate pool under budget and rule cap. | Selected portfolio, budget use, uncovered cases, solver status. |
| M12 Dashboard / Export | Shows run timeline, evidence, before/after alerts, coverage heatmap, and reviewed exports. | Streamlit dashboard and analyst-reviewed Sigma/SIEM export. |
| M13 Audit / Drift | Tracks schema/configuration changes, missing fields, stale rules, review history, and regression status. | Audit trail and drift status. |

## 5. Stack

| Layer | Planned technology | Use |
|-------|--------------------|-----|
| Endpoint telemetry | Windows Event Logs, Sysmon, EVTX | Capture process and other selected event sources needed by the chosen techniques. |
| Taxonomy / rule format | MITRE ATT&CK; Sigma | Technique classification, coverage mapping, and portable rule representation. |
| Local AI | Ollama with at least two runnable 1B–8B model/configurations | Local structured-output rule synthesis and controlled model comparison. |
| Rule validation | pySigma, Hayabusa; Chainsaw on a supported subset | Parsing, field checks, offline replay, and cross-runner checks. |
| Data / storage | Python, JSONL, Parquet, DuckDB, SQLite | Normalization, analytics, run registry, rule history, and evidence metadata. |
| Service / UI | FastAPI, CLI, Streamlit | Local endpoints, reproducible execution, dashboard, review, and export. |
| Optional integrations | PostgreSQL, Elastic, Splunk, Wazuh | Versioned adapters and compatibility testing; not required for the core MVP. |

## 6. Technique Selector

The selector chooses a manageable campaign of 8–15 Windows ATT&CK techniques/sub-techniques. Selection is based on whether the behavior can be ethically and safely recorded in the project lab, whether the required Windows event source is available, whether independent positive captures can be collected, and whether realistic benign near-matches can be recorded. The selector creates a case manifest containing the ATT&CK ID, behavior description, telemetry prerequisites, expected evidence, benign comparison plan, and known coverage gaps.

- Start with techniques observable through the available Windows event sources; process-creation telemetry is the initial ingestion smoke-test source.
- Add other event sources only when required by selected techniques and verified in the lab.
- Collect 3–5 independent captures per technique, preferably across separate sessions or host-days.
- Keep the five-case MVP as an intermediate engineering milestone. Do not use it as the sole basis for a broad effectiveness claim.
- Expand to 30–60 techniques only as a stretch goal when capture, labeling, and supervisor-review resources allow.

## 7. Datasets

The principal experimental corpus is intended to be built by the research team. The uploaded proposal does not identify a ready-made public dataset as the primary ground truth; it specifies researcher-authored scenarios, approved lab captures, independent labels, reference rules, and a benign exposure corpus.

| Corpus / artifact | How it is created or used | Role in evaluation |
|-------------------|---------------------------|--------------------|
| Scenario briefs / synthetic CTI | Researcher-authored behavior descriptions, context, expected target behavior, benign alternatives, and variation policy. | Defines each case; frozen before capture and labeling. |
| Positive EVTX captures | Authorized lab activity recorded in independent sessions; includes raw hash, source, time range, host pseudonym, and run/config metadata. | Ground truth for expected behavior and replay detection. |
| Benign corpus | Normal user activity, administration, software installation/maintenance, and routine lab workload. | Measures unique benign alerts per 1,000 host-hours. |
| Reviewed variations | Recorded changes judged to preserve the underlying behavior; labels and rationale are independently reviewed. | Held-out robustness evaluation. |
| Behavior-changing cases | Variations that alter the behavior or expected label. | Labeled separately; not mixed into the semantics-preserving robustness denominator. |
| Reference Sigma rules | Analyst-authored rules created under the same brief and development access; test-equivalent examples are excluded from RAG. | Human-authored comparison baseline. |
| RAG corpus | Training cases, hand-written example rules, field notes, and approved prior revisions with document IDs. | Generation context with retrieval provenance and exclusion tracking. |

Development, validation, and locked final test sets are separated by capture/session/host-day. Duplicate records, sibling variants, and captures from the same source must not cross splits. Test labels are not available to generation or tuning. Public references such as ATT&CK and Sigma are classification and format resources; they do not replace locally captured ground truth.

## 8. Runs on Your PC

PurpleLoop is designed as a local-first research pipeline. The model is run locally through Ollama; raw EVTX and derived event data are processed on the research workstation; SQLite stores run and review metadata; DuckDB/Parquet support analytics; FastAPI and the CLI share validation logic; Streamlit provides the dashboard. The core replay and evaluation workflow is intended to work offline after the required software, model files, rule definitions, and datasets have been staged.

- A Windows lab machine or Windows VM is required for the Windows telemetry capture campaign and Sysmon/Event Log collection.
- The analysis pipeline can be developed as local Python services. The exact host OS, Python version, and pinned tool versions must be recorded during Week 1.
- At least two runnable local LLM configurations in the 1B–8B model class are compared using identical inputs, revision limits, and token budgets.
- Exact hardware requirements are not yet established. Latency, peak memory, model validity, and failure rate will be measured on the actual PC; no universal RAM/GPU minimum is promised here.
- Raw logs remain in an access-controlled local location. Derived datasets are pseudonymized; rule export requires analyst approval.

A documented offline command should run the pipeline from a case manifest through profiling, synthesis, validation, repair, robustness testing, portfolio selection, and evidence-report export.

## 9. Novelty & Publishability

The proposed contribution is an integrated and experimentally testable workflow rather than a claim that individual components such as RAG, Sigma generation, LLM agents, or feedback-based repair are new. Related work already investigates rule generation, intermediate representations, iterative feedback, CTI-to-rule conversion, and evasion robustness [1–8].

- **Evidence lineage:** trace scenario excerpt → captured EVTX → observed field profile → rule version → matched event IDs → revision → portfolio decision.
- Field-grounded generation with explicit abstention when required telemetry is not observed or evidence does not support a predicate.
- A controlled comparison of no repair, judge-only repair, and offline replay-feedback repair from the same initial candidate.
- A held-out robustness protocol that distinguishes behavior-preserving variants from behavior-changing cases and benign schema/format fixtures.
- Portfolio selection based on verified technique coverage under a measured unique-benign-alert budget and rule-count cap.
- A paired evaluation across human-authored reference rules, direct one-shot LLM output, full PurpleLoop, ablations, and local model/resource trade-offs.

> **Publication positioning.** A defensible paper claim would focus on fixed-budget held-out recall, verified coverage, robustness, and reproducibility. Novelty must be checked against a systematic literature review, and publication is conditional on independent data, sound labels, complete evaluation, and peer review.

## 10. Outcomes & Next Steps

| Deliverable | Acceptance evidence |
|-------------|---------------------|
| Reproducible source repository and CI tests | One documented offline command; pinned dependencies; tests for missing fields, duplicates, failed conversion, retries, and budget constraints. |
| Research dataset and manifests | Capture/import specification, raw-to-derived hashes, source/license notes, pseudonymized labels, split manifests, and release permissions. |
| Rule generation and lineage | Versioned Sigma candidates, retrieval provenance, parent/child revision history, evidence references, abstention reasons. |
| Evaluation outputs | Validity, run recall, benign alerts/exposure, robustness, verified coverage, runtime, model usage, peak memory, and uncertainty. |
| Portfolio and dashboard | Selected rule set, budget consumption, uncovered cases, coverage heatmap, audit/drift view, analyst-reviewed exports. |
| Academic outputs | Thesis, demonstration, reproducibility guide, and journal/conference manuscript draft; hypotheses reported as supported, unsupported, or inconclusive. |

**Immediate next steps:** finalize inclusion criteria and the case list; confirm authorized lab capture and reviewer availability; freeze label and split protocols; establish the tool/model version matrix; collect the first independent captures; build the five-case MVP; then proceed to the full campaign and locked evaluation.
