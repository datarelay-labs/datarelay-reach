# Bilingual report templates v0.1
Use REPORT_STANDARD; placeholders are mandatory fields, not sample evidence.
## Detailed / Case (DOCX)
Title 제목: [case ID] / [revision]; environment 환경; tenant; period 기간; author/model; reviewer; status COMPLETE/PARTIAL. Summary 요약: [observed finding, verdict, outcome, confidence, impact, gaps]. Inventory 전체 경보: [source alert ID / product / observed behavior / verdict / outcome / confidence / evidence refs / missing]. Evidence 증거: [ID / source record / time / original excerpt or private pointer / capture / hash availability]. Timeline 타임라인: [UTC / local / observation / entity / IDs / uncertainty]. Hypotheses 가설: [support / contradiction / alternatives]. ATT&CK: [version / technique / IDs / confidence]. Scope 영향: [observed vs possible]. Recommendations 권고: [priority / owner / evidence / action NOT EXECUTED]. Review 검토: [reviewer, corrections].
## Individual Alert (DOCX/PPTX)
Alert identity, detector premise, raw event, context pivots, alternative hypotheses, outcome and verdict, scope, follow-up, evidence appendix.
## IR Recommendation (DOCX/PPTX)
Validated findings, impacted entities, prioritized proposed containment/investigation/recovery, dependencies, owners and validation criteria; no executed actions.
## Executive summary (PPTX/DOCX)
Case and coverage → verdict/outcome → evidence-backed timeline → impact → decisions/next actions and uncertainty. One slide per stage; no private artifact in public repo.
## Daily SOC (DOCX/PPTX)
Period/timezone, unique case revisions and alerts, by verdict/outcome, critical open risks, incomplete cases, coverage and analyst actions (recommended vs performed).
## Weekly threat analysis (DOCX/PPTX)
Period and cohort, trends with comparable denominators, attack families and evidence-backed patterns, repeated assets, changes in visibility, priority actions, limitations. Do not infer trends from changed collection coverage.
For all: preserve source IDs and code values across KR/EN; rendered Office templates pending.
