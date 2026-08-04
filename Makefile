PYTHON := .venv/bin/python

.PHONY: ingest analyze test clean

ingest:
	$(PYTHON) -m src.deception.ingest

analyze:
	$(PYTHON) -m src.deception.analyze

test:
	$(PYTHON) -m pytest -q

clean:
	rm -rf .pytest_cache
	rm -rf __pycache__
	find . -name "__pycache__" -type d -exec rm -rf {} +
all: test ingest analyze

run: test ingest analyze

