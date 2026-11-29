## Summary

- What skill(s), script(s), or fix does this PR introduce?

## Verification Checklist

- [ ] `make check` passes locally (or each equivalent command in the README)
- [ ] `python3 skills/skill-authoring/scripts/validate_skill.py --all --strict skills` passes with 0 errors and 0 warnings
- [ ] `python3 -m unittest discover -s tests -v` passes with 100% pass rate
- [ ] Every modified or new skill is self-contained (zero external runtime dependencies and no links outside its skill directory)
- [ ] Security-sensitive validator or workflow changes include malicious-input and safe-input regression tests
