## Summary

- What skill(s), script(s), or fix does this PR introduce?

## Verification Checklist

- [ ] `python3 skills/skill-authoring/scripts/validate_skill.py --all --strict skills` passes with 0 errors and 0 warnings
- [ ] `python3 skills/github-actions-audit/scripts/audit_workflows.py --path .github/workflows --fail-on low` passes with 0 findings
- [ ] `python3 -m unittest discover -s tests -v` passes with 100% pass rate
- [ ] Every modified or new skill is self-contained (zero external runtime dependencies and no links outside its skill directory)
