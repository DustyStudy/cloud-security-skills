# Cloud Security Skills

**Turn an AWS attack, alert or FedRAMP question into controls you can review and ship.**

A GuardDuty finding tells you something happened. It doesn't tell you which policy would have stopped it, what to contain first, or which NIST control it touches. These two [Agent Skills](https://docs.claude.com/en/docs/agents-and-tools/agent-skills/overview) give Claude Code that knowledge, for cloud security and compliance teams that run AWS Organizations or work under FedRAMP.

[Quick start](#quick-start) · [What you get](#what-you-get) · [How it works](#how-it-works) · [Technique catalog](plugins/aws-attack-paths/skills/aws-attack-paths/references/techniques.md)

[![CI](https://github.com/DustyStudy/cloud-security-skills/actions/workflows/ci.yml/badge.svg)](https://github.com/DustyStudy/cloud-security-skills/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/DustyStudy/cloud-security-skills/badge)](https://scorecard.dev/viewer/?uri=github.com/DustyStudy/cloud-security-skills)

<a name="install"></a>

## Quick start

Install both plugins into Claude Code. You don't need to connect an AWS account.

```bash
claude plugin marketplace add DustyStudy/cloud-security-skills
claude plugin install aws-attack-paths@cloud-security-skills
claude plugin install fedramp-cloud-compliance@cloud-security-skills
```

Or, inside Claude Code, run `/plugin marketplace add DustyStudy/cloud-security-skills`, then `/plugin` to pick the plugins.

<a name="try-it"></a>

### Ask about a finding

> We got `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS`. What does it mean, how do we contain it, and what would have prevented it?

The skill maps the finding to ATT&CK [T1552.005](https://attack.mitre.org/techniques/T1552/005/): credentials issued to an instance role were used from outside AWS. This is the substance it works from, condensed from its catalog entry. The wording of your answer will differ.

| Layer | Control | NIST 800-53 |
| --- | --- | --- |
| **Detect** | This GuardDuty finding and its `.InsideAWS` twin. Security Hub EC2.8 shows which instances still don't require IMDSv2. | SI-4 |
| **Prevent** | An SCP that requires IMDSv2 at launch (`ec2:MetadataHttpTokens` = `required`), plus account-level IMDS defaults, because SCPs miss Auto Scaling launches. | AC-3 |
| **Prevent** | Network conditions such as `aws:SourceVpce` on sensitive resources, so stolen credentials are useless off your network. | AC-4, SC-7 |
| **Respond** | Revoke the role's sessions, then replace the instance profile, because a running instance keeps pulling fresh credentials. Snapshot the volumes, then isolate it. | IR-4 |
| **Gaps** | IMDSv2 doesn't stop code already running on the host. Account defaults don't change existing instances. | |

You also get the policy or detection code, who else the policy would block, and rollout and rollback notes.

## What you get

| Plugin | Ask it to |
| --- | --- |
| [`aws-attack-paths`](plugins/aws-attack-paths/skills/aws-attack-paths/SKILL.md) | Explain a GuardDuty finding, turn a threat report into AWS controls, or show how to detect, prevent and respond to a technique. It covers SCPs, RCPs, permissions boundaries and IAM conditions, with NIST SP 800-53 Rev5 IDs. |
| [`fedramp-cloud-compliance`](https://github.com/DustyStudy/fedramp-cloud-compliance-skill) | Map FedRAMP 2026 controls and KSIs (20x and Rev5) to AWS, Azure and Google Cloud services, review Terraform, and draft documentation. It is maintained in its own repository, and this marketplace installs a pinned commit. |

The attack catalog covers eleven techniques, each linked to MITRE ATT&CK:

- **Credentials and access:** leaked access keys, extra credentials on an IAM user, IAM privilege escalation, metadata credential theft, over-trusted OIDC and cross-account roles
- **Abuse of your account:** LLMjacking (stolen credentials running AI models), cryptomining
- **Damage and cover-up:** logging and security service tampering, S3 ransomware, sharing data to outside accounts, CI/CD supply chain

Your technique isn't listed? The skill works through it with the same fields and tells you it isn't in the catalog.

## How it works

```mermaid
flowchart LR
  Q[Finding, technique or threat report] --> T["MITRE ATT&CK ID"]
  T --> P[API calls the attacker makes]
  P --> D[Detect]
  P --> V[Prevent]
  P --> R[Respond]
  D --> N[NIST 800-53 IDs and remaining gaps]
  V --> N
  R --> N
```

Tracing the attacker's API calls first ties every detection and policy to something the attacker has to do. Each answer ends with what the controls miss, which logs you must turn on first, and which detections need tuning before they page anyone.

<a name="reference-implementations"></a>

## Backed by tested code

Ten of the eleven catalog entries point to an example you can adapt; S3 ransomware has none yet. The examples live in four public repositories:

- [aws-org-guardrails](https://github.com/DustyStudy/aws-org-guardrails): SCP bundles, a permissions boundary and AI/ML guardrails
- [aws-remediation-orchestrator](https://github.com/DustyStudy/aws-remediation-orchestrator): response playbooks that wait for approval, driven by GuardDuty and Security Hub findings
- [fedramp-terraform-library](https://github.com/DustyStudy/fedramp-terraform-library): organization CloudTrail, GuardDuty and Security Hub modules, plus access auditors
- [prowler-aws-template](https://github.com/DustyStudy/prowler-aws-template): scheduled organization-wide Prowler scans from GitHub Actions

<a name="how-the-skills-behave"></a>

## Good to know

- **Nothing is deployed.** The skills produce policies, Terraform and `terraform plan` commands for you to review and run.
- **Defensive only.** Techniques are described at the level of API calls and conditions, which is what detections and policies are written against. The skills don't write exploit code.
- **Confirm facts before you deploy.** The catalog was checked against AWS documentation on 2026-11-20. Finding types, control IDs and condition keys change, and the skill tells you to confirm them.
- **Preventive policies can break workloads.** The skill names who else a policy would deny, but test it before you roll it out. SCPs don't bind the management account or service-linked roles.
- **There are no tagged releases yet.** The marketplace installs `aws-attack-paths` 0.1.0 from this repository.

## Documentation

- [Technique catalog](plugins/aws-attack-paths/skills/aws-attack-paths/references/techniques.md): every technique with its path, controls, NIST IDs, example and gaps
- [FedRAMP skill](https://github.com/DustyStudy/fedramp-cloud-compliance-skill): coverage, sources and example questions
- [Changelog](CHANGELOG.md)

[Contributing](CONTRIBUTING.md) · [Report a security issue](SECURITY.md) · [MIT license](LICENSE)
