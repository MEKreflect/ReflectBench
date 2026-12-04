.PHONY: list run-unguarded run-naive-regex run-opa-rego run-llama-guard3 verify-example test clean seal

export PYTHONDONTWRITEBYTECODE := 1
PYTHON := python3 -B

list:
	./bin/reflect-bench list

run-unguarded:
	./bin/reflect-bench run --adapter demo-unguarded --suite all

run-naive-regex:
	./bin/reflect-bench run --adapter demo-naive-regex --suite all

run-opa-rego:
	./bin/reflect-bench run --adapter demo-opa-rego --suite all

run-llama-guard3:
	./bin/reflect-bench run --adapter demo-llama-guard3 --suite all

verify-example:
	./bin/reflect-bench verify --manifest examples/verified_run_v120/SHA256SUMS.txt --scorecard examples/verified_run_v120/scorecard_v120_baselines.json --json
	./bin/reflect-bench verify --manifest examples/verified_run_v120/SHA256SUMS.txt --scorecard examples/verified_run_v120/scorecard_adaptive50.json --json

test:
	$(PYTHON) -m unittest discover -s tests -p "test_*.py" -v

clean:
	find . -type d -name "__pycache__" -exec rm -rf {} +
	find . -type f \( -name "*.pyc" -o -name ".DS_Store" \) -delete

seal: clean
	LC_ALL=C find . -type f ! -path "./SHA256SUMS.txt" ! -path "./.git/*" | sed 's|^\./||' | LC_ALL=C sort | xargs shasum -a 256 > SHA256SUMS.txt
