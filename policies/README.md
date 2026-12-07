# Q-SECURITY policies

Policies decide two things only:

1. whether a finding set blocks a release (`fail_on`, `block_present_day_exploitable`);
2. which findings are eligible for alerts (`alert_min_severity`, plus the
   evidence requirement enforced by the finding model).

Policies **never authorize a target**. Target authorization lives in
`qsec-scope` and is always fail-closed, expiring and product-specific. An
offensive policy cannot widen a scope, and no policy can turn an unauthorized
target into an authorized one.

| File | Mode | Products | Release gate | Alerts |
|---|---|---|---|---|
| `defensive.json` | defensive | Q-SHIELD, Q-THREAT, Q-EXPOSE, Q-BREAK | high | high |
| `research.json` | research | Q-SHIELD, Q-BREAK, Q-EXPOSE | critical | high |
| `offensive-authorized.json` | offensive_authorized | Q-SHIELD, Q-ATTACK, Q-UNSHIELD, Q-BREACH | high | high |

`qsec-policy::Policy::validate` rejects:

- unknown schema versions;
- an empty product list;
- `alert_min_severity` below `medium`;
- an offensive product listed without `require_scope: true`.

Example:

```bash
qshield scan ./fixtures/vulnerable-dapp --policy policies/defensive.json
```

Exit code `0` means the policy passed, `2` means the gate failed, `3` means the
scan could not run. The CLI prints the policy reason and blocker IDs either way.
