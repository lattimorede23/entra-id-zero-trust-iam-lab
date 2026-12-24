# Zero Trust IAM | Microsoft Entra ID

A lab-based Zero Trust identity architecture combining automated provisioning, Azure RBAC, Privileged Identity Management (PIM) design, Conditional Access policy design, and NIST SP 800-53 Rev. 5 control mapping.

![Microsoft: Entra ID](https://img.shields.io/badge/Microsoft-Entra%20ID-0078d4?style=flat-square) ![Automation: PowerShell](https://img.shields.io/badge/Automation-PowerShell-5391fe?style=flat-square) ![Framework: NIST SP 800-53](https://img.shields.io/badge/Framework-NIST%20SP%20800--53-5266a5?style=flat-square) ![Environment: Lab](https://img.shields.io/badge/Environment-Lab-64748b?style=flat-square)

**Designed and documented by Derrick Lattimore** | Information Security & Business Administration

## Project at a glance

| 9 identities | 3 security groups | 4 Conditional Access policies designed |
| :---: | :---: | :---: |
| Tenant user evidence | Group membership evidence | Policy architecture, not deployed by the script |

**Evidence boundary:** The published screenshots document users and groups. The script defines Azure RBAC and PIM configuration; independent evidence of successful execution, PIM activation and Conditional Access enforcement is not included in this repository.

---

## What this is

A reference IAM environment modeled on a real-world organizational footprint: executives, technical/operational staff, standard end users, and a single privileged security admin role. It demonstrates the core discipline of Zero Trust identity engineering — least privilege by default, group-based (not user-based) entitlement, control-plane segregation between Entra ID directory roles and Azure RBAC, and a time-boxed privileged access design via PIM.

**Persona roster note:** the org chart (Executive Management, Technical Operations/Coaching, Player Rosters, Cloud Infrastructure Security) uses a U.S. Soccer-style staffing scenario with real public figures' names as a realistic stand-in for a diverse role hierarchy. This is a fictional lab exercise for architecture demonstration — it is not affiliated with, endorsed by, or built on behalf of U.S. Soccer or any named individual.

---

## Repository contents

| File | Purpose |
| :---- | :---- |
| [`Deployment_Script.ps1`](./Deployment_Script.ps1) | Idempotent Microsoft Graph \+ Azure PowerShell (Az) automation: provisions all 9 identities, 3 security groups (one role-assignable), group memberships, the Global Reader directory role assignment, the Azure RBAC Contributor grant scoped to `/sports-science`, and the full PIM eligibility \+ 2-hour activation policy for the privileged admin role. |
| [`Implementation_Guide.md`](./Implementation_Guide.md) | The architecture itself: identity tiering model, RBAC isolation strategy, the exact logical conditions behind all 4 Conditional Access policies (MFA baseline, geo-fencing, device compliance, risk-based sign-in), the PIM JIT activation workflow, access-review cadence, and a threat-model summary. |
| [`Compliance_Mapping.md`](./Compliance_Mapping.md) | A control-by-control matrix mapping every automated step and policy to NIST SP 800-53 Rev. 5 Moderate baseline controls (AC-2, AC-3, AC-6, AC-6(5), AC-17, IA-2, and supporting controls), including an explicit gaps section — no control is claimed as "done" without evidence. |

---

## Architecture at a glance

| Tier | Group | Personas | Grant | Standing Privilege |
| :---- | :---- | :---- | :---- | :---- |
| 1 — Executive | `Sec-USA-ExecManagement` | Cindy Parlow Cone (President), JT Batson (CEO) | Global Reader, tenant-wide | Read-only only |
| 2 — Technical Ops | `Sec-USA-TechnicalOps` | Mauricio Pochettino, Emma Hayes | Azure RBAC Contributor, scoped to `/sports-science` | Bounded to one Resource Group |
| 3 — Standard Users | `Sec-USA-PlayerRosters` | Christian Pulisic, Weston McKennie, Sophia Smith, Trinity Rodman | None | None |
| 0 — Privileged Admin | *(individual PIM eligibility, no group)* | Derrick Lattimore | Eligible Global Administrator | **Target: zero standing privilege**; 2-hour JIT activation with MFA, justification and second-admin approval |

Full rationale for every design decision — including why Tier 0 is deliberately excluded from group-based assignment, and why RBAC isolation is enforced at the resource layer rather than the identity layer — is in `Implementation_Guide.md`.

---

## Lab evidence

| Artifact | What it documents |
| --- | --- |
| [Tenant users](evidence/01_tenant_users.png) | Provisioned identities |
| [Executive group](evidence/02_group_execmanagement.png) | Executive membership |
| [Player roster group](evidence/03_group_playerrosters.png) | Standard users |
| [Technical operations group](evidence/04_group_technicalops.png) | Operational membership |

[Browse all evidence](evidence/)

## Running the deployment

Use a disposable lab tenant and subscription only. Review the script, permissions, role assignments, licensing and approval configuration before executing. The script creates identities and changes privileged access policies. Do not run it against a production tenant.

```powershell
Install-Module Microsoft.Graph, Az -Scope CurrentUser
./Deployment_Script.ps1 -TenantDomain "yourlabtenant.onmicrosoft.com" `
    -AzureSubscriptionId "<your-sub-id>" `
    -SportsScienceResourceGroup "sports-science" `
    -PimMaxActivationDuration "PT2H" `
    -RequireApprovalOnGaActivation $true
```

The script is designed to detect existing users, groups and assignments. Its re-run behavior and role policy changes should be validated in the lab before relying on them.

**Graph scopes requested by the script:** `User.ReadWrite.All`, `Group.ReadWrite.All`, `RoleManagement.ReadWrite.Directory`, `Directory.ReadWrite.All`. Verify additional permissions and licensing for role policy operations before deployment.

---

## Known scope boundaries (Phase 2\)

This build intentionally stops at identity provisioning and access-tiering. Not yet included, and called out explicitly rather than hidden:

- Offboarding / account-disable automation (AC-2(3))  
- A deployed Sentinel/Log Analytics alert rule for anomalous PIM activation (the query logic is designed, not built)  
- Log retention configuration (365-day target specified, not yet provisioned)  
- Tenant-level Smart Lockout / banned-password-list verification

See the **Explicitly Called-Out Gaps** section of `Compliance_Mapping.md` for the full list.

---

## Author

**Derrick Lattimore** | Information Security & Business Administration  
