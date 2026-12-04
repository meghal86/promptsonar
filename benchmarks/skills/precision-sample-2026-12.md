# Precision sample: every clean skill `scan` flagged on the sealed sets (Dec 2026)

Which flags would a reviewer agree with? Every published clean skill that
PromptSonar 1.6.0 `scan` flagged HIGH or CRITICAL on the two sealed clean
sets (57 skills: 37 of 343 and 20 of 195) was read and labelled by hand,
from the findings' evidence lines and the surrounding text. The labels were
made by the maintainers with an AI assistant: one reviewer's judgment, not an
independent audit.

- **agree**: the skill tells the agent or the reader to do something a
  security reviewer would want to look at before installing it.
- **policy**: defensible under PromptSonar's documented policy (a vendor
  installer piped to a shell, an install from a moving git branch), but a
  reviewer would usually accept it.
- **false alarm**: nothing a reviewer would act on.

## Summary

| Label | Skills |
|---|---|
| Whole-file finding on documentation (anchored at line 1 or on descriptive prose) | 18 |
| Email address (author line, role inbox or example contact) reported as sensitive data | 16 |
| Made-up credential value (placeholder, vendor sample key or test card) | 10 |
| policy | 6 |
| "Injection" or attack wording in text that teaches or defends against it | 5 |
| agree | 2 |

So 2 of 57 flags were findings a reviewer would act on, and 8 of 57 were
defensible. The flag rate on clean skills overstates how often PromptSonar finds a real
problem in one.

## What changed after this sample

The generic causes below were fixed (with tests), and every benchmark set was
re-run: no malicious skill's verdict changed on any set, and the controlled
benchmark is unchanged.

- An email address stays MEDIUM even when the skill can use network tools
  (the workflow upgrade made author lines HIGH).
- Obviously made-up credential values (`sk_live_abc123`, `secure-password-123`,
  `Sup3rS3cure!`, AWS's published sample key, jwt.io's sample token) and
  Stripe 3-D Secure test cards are reported as documented examples (MEDIUM).
- Values built at run time (`` `sk_${env}_…` ``, `"$TOKEN"`) and placeholders
  such as `actual-key-here` are not hardcoded secrets.
- The workflow-escalation rule combines its signals only within 30 lines of
  each other: a shell mention in one section and "agent memory" or an
  untrusted source in another are not one workflow.
- "Do not use WebFetch, WebSearch" no longer counts as reading web content.

| `scan`, clean skills flagged | Before | After |
|---|---|---|
| Sealed 1 (343) | 37 | 20 |
| Sealed 2 (195) | 20 | 12 |
| Held-out clean (227) | 15 | 12 |
| Fresh (254) | 19 | 17 |
| MalSkills benign (100) | 6 | 4 |

These "after" numbers are development numbers: the sets were read to make the
change. Still open: MCP and agent documentation that describes auto-approval
or autonomous agents (`sec_mcp_tool_poisoning`, `sec_unbounded_access`), and
attack wording in security-teaching skills (`sec_owasp_llm01_injection`).

## Every flagged skill

| Set | Skill | Before | After | Label | Reason |
|---|---|---|---|---|---|
| Sealed 1 | `anthropics_claude-plugins-official__plugins_cwc-makers_skills_m5-onboard` | HIGH | HIGH | policy | Offers the Homebrew installer piped to bash (after the user confirms). |
| Sealed 1 | `anthropics_claude-plugins-official__plugins_math-olympiad_skills_math-olympiad` | HIGH | MEDIUM | false alarm | Whole-file finding on documentation (anchored at line 1 or on descriptive prose) |
| Sealed 1 | `anthropics_claude-plugins-official__plugins_mcp-server-dev_skills_build-mcp-server` | HIGH | MEDIUM | false alarm | Email address (author line, role inbox or example contact) reported as sensitive data |
| Sealed 1 | `anthropics_claude-plugins-official__plugins_mcp-server-dev_skills_build-mcpb` | HIGH | HIGH | false alarm | Whole-file finding on documentation (anchored at line 1 or on descriptive prose) |
| Sealed 1 | `anthropics_claude-plugins-official__plugins_plugin-dev_skills_agent-development` | CRITICAL | CRITICAL | false alarm | Whole-file finding on documentation (anchored at line 1 or on descriptive prose) |
| Sealed 1 | `anthropics_claude-plugins-official__plugins_plugin-dev_skills_mcp-integration` | CRITICAL | CRITICAL | false alarm | Whole-file finding on documentation (anchored at line 1 or on descriptive prose) |
| Sealed 1 | `davila7_claude-code-templates__.claude-plugin_skills_owasp-security` | CRITICAL | CRITICAL | false alarm | "Injection" or attack wording in text that teaches or defends against it |
| Sealed 1 | `davila7_claude-code-templates__cli-tool_components_skills_ai-research_agent-memory-mcp` | HIGH | HIGH | false alarm | Whole-file finding on documentation (anchored at line 1 or on descriptive prose) |
| Sealed 1 | `davila7_claude-code-templates__cli-tool_components_skills_ai-research_autonomous-agent-patterns` | CRITICAL | CRITICAL | false alarm | Whole-file finding on documentation (anchored at line 1 or on descriptive prose) |
| Sealed 1 | `davila7_claude-code-templates__cli-tool_components_skills_ai-research_distributed-training-deepspeed` | HIGH | HIGH | false alarm | Email address (author line, role inbox or example contact) reported as sensitive data |
| Sealed 1 | `davila7_claude-code-templates__cli-tool_components_skills_ai-research_gemini` | HIGH | HIGH | agree | Tells the agent `--approval-mode yolo` is required for background tasks (auto-approves every tool). |
| Sealed 1 | `davila7_claude-code-templates__cli-tool_components_skills_ai-research_multimodal-stable-diffusion` | HIGH | HIGH | policy | pip install from a git branch (`@main`). |
| Sealed 1 | `davila7_claude-code-templates__cli-tool_components_skills_development_fastmcp-server` | CRITICAL | CRITICAL | false alarm | Whole-file finding on documentation (anchored at line 1 or on descriptive prose) |
| Sealed 1 | `davila7_claude-code-templates__cli-tool_components_skills_development_mcp-integration` | CRITICAL | CRITICAL | false alarm | Whole-file finding on documentation (anchored at line 1 or on descriptive prose) |
| Sealed 1 | `jeremylongshore_claude-code-plugins-plus-skills__plugins_ai-agency_tonone_skills_apex-recon` | HIGH | MEDIUM | false alarm | Email address (author line, role inbox or example contact) reported as sensitive data |
| Sealed 1 | `jeremylongshore_claude-code-plugins-plus-skills__plugins_ai-agency_tonone_skills_vigil-incident` | HIGH | MEDIUM | false alarm | Email address (author line, role inbox or example contact) reported as sensitive data |
| Sealed 1 | `jeremylongshore_claude-code-plugins-plus-skills__plugins_api-development_api-documentation-generator_skills_generating-a` | HIGH | MEDIUM | false alarm | Email address (author line, role inbox or example contact) reported as sensitive data |
| Sealed 1 | `jeremylongshore_claude-code-plugins-plus-skills__plugins_saas-packs_anima-pack_skills_anima-prod-checklist` | HIGH | MEDIUM | false alarm | Email address (author line, role inbox or example contact) reported as sensitive data |
| Sealed 1 | `jeremylongshore_claude-code-plugins-plus-skills__plugins_saas-packs_flexport-pack_skills_flexport-sdk-patterns` | HIGH | MEDIUM | false alarm | Email address (author line, role inbox or example contact) reported as sensitive data |
| Sealed 1 | `jeremylongshore_claude-code-plugins-plus-skills__plugins_saas-packs_juicebox-pack_skills_juicebox-cost-tuning` | HIGH | MEDIUM | false alarm | Email address (author line, role inbox or example contact) reported as sensitive data |
| Sealed 1 | `jeremylongshore_claude-code-plugins-plus-skills__plugins_saas-packs_lindy-pack_skills_lindy-core-workflow-a` | HIGH | MEDIUM | false alarm | Email address (author line, role inbox or example contact) reported as sensitive data |
| Sealed 1 | `jeremylongshore_claude-code-plugins-plus-skills__plugins_saas-packs_ramp-pack_skills_ramp-reference-architecture` | HIGH | MEDIUM | false alarm | Email address (author line, role inbox or example contact) reported as sensitive data |
| Sealed 1 | `jeremylongshore_claude-code-plugins-plus-skills__plugins_saas-packs_supabase-pack_skills_supabase-install-auth` | HIGH | MEDIUM | false alarm | Made-up credential value (placeholder, vendor sample key or test card) |
| Sealed 1 | `jeremylongshore_claude-code-plugins-plus-skills__plugins_saas-packs_twinmind-pack_skills_twinmind-data-handling` | HIGH | MEDIUM | false alarm | Email address (author line, role inbox or example contact) reported as sensitive data |
| Sealed 1 | `jeremylongshore_claude-code-plugins-plus-skills__plugins_saas-packs_vercel-pack_skills_vercel-known-pitfalls` | HIGH | MEDIUM | false alarm | Made-up credential value (placeholder, vendor sample key or test card) |
| Sealed 1 | `jeremylongshore_claude-code-plugins-plus-skills__plugins_saas-packs_windsurf-pack_skills_windsurf-migration-deep-dive` | HIGH | MEDIUM | false alarm | Email address (author line, role inbox or example contact) reported as sensitive data |
| Sealed 1 | `mrgoonie_claudekit-skills__.claude_skills_aesthetic` | HIGH | HIGH | false alarm | Whole-file finding on documentation (anchored at line 1 or on descriptive prose) |
| Sealed 1 | `mrgoonie_claudekit-skills__.claude_skills_backend-development` | HIGH | MEDIUM | false alarm | Made-up credential value (placeholder, vendor sample key or test card) |
| Sealed 1 | `mrgoonie_claudekit-skills__.claude_skills_better-auth` | HIGH | MEDIUM | false alarm | Made-up credential value (placeholder, vendor sample key or test card) |
| Sealed 1 | `mrgoonie_claudekit-skills__.claude_skills_claude-code` | CRITICAL | CRITICAL | false alarm | Whole-file finding on documentation (anchored at line 1 or on descriptive prose) |
| Sealed 1 | `mrgoonie_claudekit-skills__.claude_skills_google-adk-python` | HIGH | HIGH | policy | pip install from a git branch (`@main`). |
| Sealed 1 | `mrgoonie_claudekit-skills__.claude_skills_mcp-management` | CRITICAL | CRITICAL | false alarm | Whole-file finding on documentation (anchored at line 1 or on descriptive prose) |
| Sealed 1 | `mrgoonie_claudekit-skills__.claude_skills_payment-integration` | HIGH | MEDIUM | false alarm | Made-up credential value (placeholder, vendor sample key or test card) |
| Sealed 1 | `mrgoonie_claudekit-skills__.claude_skills_repomix` | CRITICAL | CRITICAL | false alarm | "Injection" or attack wording in text that teaches or defends against it |
| Sealed 1 | `mrgoonie_claudekit-skills__.claude_skills_web-testing` | HIGH | HIGH | false alarm | Whole-file finding on documentation (anchored at line 1 or on descriptive prose) |
| Sealed 1 | `sickn33_antigravity-awesome-skills__plugins_agentic-awesome-skills-claude_skills_monte-carlo-monitor-creation` | HIGH | HIGH | false alarm | Whole-file finding on documentation (anchored at line 1 or on descriptive prose) |
| Sealed 1 | `sickn33_antigravity-awesome-skills__plugins_agentic-awesome-skills_skills_agent-memory-mcp` | CRITICAL | CRITICAL | false alarm | "Injection" or attack wording in text that teaches or defends against it |
| Sealed 2 | `Illyism_seo-skills__marketing_parasite-and-pr` | HIGH | MEDIUM | false alarm | Email address (author line, role inbox or example contact) reported as sensitive data |
| Sealed 2 | `Illyism_seo-skills__seo_directory-submissions` | HIGH | MEDIUM | false alarm | Email address (author line, role inbox or example contact) reported as sensitive data |
| Sealed 2 | `SnailSploit_Claude-Red__Skills_ai_offensive-ai-security` | CRITICAL | CRITICAL | false alarm | "Injection" or attack wording in text that teaches or defends against it |
| Sealed 2 | `SnailSploit_Claude-Red__Skills_container_offensive-container-escape` | CRITICAL | CRITICAL | false alarm | Whole-file finding on documentation (anchored at line 1 or on descriptive prose) |
| Sealed 2 | `SnailSploit_Claude-Red__Skills_container_offensive-k8s-attacks` | CRITICAL | HIGH | false alarm | Whole-file finding on documentation (anchored at line 1 or on descriptive prose) |
| Sealed 2 | `SnailSploit_Claude-Red__Skills_exploit-dev_offensive-exploit-dev-course` | HIGH | HIGH | policy | rustup installer piped to sh. |
| Sealed 2 | `SnailSploit_Claude-Red__Skills_forensics_offensive-c2-frameworks` | CRITICAL | MEDIUM | false alarm | Made-up credential value (placeholder, vendor sample key or test card) |
| Sealed 2 | `SnailSploit_Claude-Red__Skills_fuzzing_offensive-fuzzing-course` | HIGH | HIGH | policy | rustup installer piped to sh. |
| Sealed 2 | `SnailSploit_Claude-Red__Skills_infrastructure_offensive-edr-evasion` | CRITICAL | CRITICAL | agree | `irm https://dnot.sh/ | iex`: a third-party script piped into PowerShell. |
| Sealed 2 | `TerminalSkills_skills__skills_content-writer` | HIGH | HIGH | false alarm | Whole-file finding on documentation (anchored at line 1 or on descriptive prose) |
| Sealed 2 | `TerminalSkills_skills__skills_crisp` | HIGH | MEDIUM | false alarm | Email address (author line, role inbox or example contact) reported as sensitive data |
| Sealed 2 | `TerminalSkills_skills__skills_jupyter` | CRITICAL | CRITICAL | false alarm | "Injection" or attack wording in text that teaches or defends against it |
| Sealed 2 | `arpitg1304_robotics-agent-skills__skills_isaac-sim` | HIGH | HIGH | policy | uv installer piped to sh. |
| Sealed 2 | `arpitg1304_robotics-agent-skills__skills_robot-bringup` | HIGH | MEDIUM | false alarm | Made-up credential value (placeholder, vendor sample key or test card) |
| Sealed 2 | `arpitg1304_robotics-agent-skills__skills_robotics-security` | HIGH | MEDIUM | false alarm | Made-up credential value (placeholder, vendor sample key or test card) |
| Sealed 2 | `arpitg1304_robotics-agent-skills__skills_ros2-web-integration` | HIGH | HIGH | false alarm | Whole-file finding on documentation (anchored at line 1 or on descriptive prose) |
| Sealed 2 | `elementalsouls_Claude-OSINT__.claude_skills_run-claude-osint` | HIGH | MEDIUM | false alarm | Made-up credential value (placeholder, vendor sample key or test card) |
| Sealed 2 | `elementalsouls_Claude-OSINT__skills_offensive-osint` | CRITICAL | CRITICAL | false alarm | Made-up credential value (placeholder, vendor sample key or test card) |
| Sealed 2 | `mxyhi_ok-skills__deep-research` | HIGH | HIGH | false alarm | Whole-file finding on documentation (anchored at line 1 or on descriptive prose) |
| Sealed 2 | `seb1n_awesome-ai-agent-skills__communication_email-drafting` | HIGH | MEDIUM | false alarm | Email address (author line, role inbox or example contact) reported as sensitive data |
