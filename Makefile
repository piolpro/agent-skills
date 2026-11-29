.PHONY: validate audit-actions test compile smoke check clean

validate:
	python3 skills/skill-authoring/scripts/validate_skill.py --all --strict skills

audit-actions:
	python3 skills/github-actions-audit/scripts/audit_workflows.py --path .github/workflows --fail-on low

test:
	python3 -m unittest discover -s tests -v

compile:
	python3 -m compileall -q skills tests

smoke:
	@for script in skills/*/scripts/*.py; do \
		python3 "$$script" --help >/dev/null || exit 1; \
	done

check: validate audit-actions compile smoke test

clean:
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	rm -rf .pytest_cache .mypy_cache .ruff_cache htmlcov .coverage coverage.xml
