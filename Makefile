.PHONY: install test lint demo api compile-contract clean

install:
	pip install -r requirements-dev.txt

test:
	pytest -v

lint:
	ruff check audit tests api verify.py demo.py scripts --line-length=120

demo:
	python demo.py

api:
	uvicorn api.app:app --reload

compile-contract:
	@echo "See scripts/compile_contract.md -- requires Node.js + solc"

clean:
	find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
	rm -rf .pytest_cache .ruff_cache .hypothesis
