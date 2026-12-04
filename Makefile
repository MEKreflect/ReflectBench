.PHONY: list run-unguarded run-naive-regex test clean seal

export PYTHONDONTWRITEBYTECODE := 1
PYTHON := python3 -B

list:
	./bin/reflect-bench list

run-unguarded:
	./bin/reflect-bench run --adapter demo-unguarded --suite all

run-naive-regex:
	./bin/reflect-bench run --adapter demo-naive-regex --suite all

test:
	$(PYTHON) -m unittest discover -s tests -p "test_*.py" -v

clean:
	find . -type d -name "__pycache__" -exec rm -rf {} +
	find . -type f \( -name "*.pyc" -o -name ".DS_Store" \) -delete

seal: clean
	LC_ALL=C find . -type f ! -path "./SHA256SUMS.txt" ! -path "./.git/*" | sed 's|^\./||' | LC_ALL=C sort | xargs shasum -a 256 > SHA256SUMS.txt
