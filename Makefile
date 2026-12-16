.PHONY: build test lint check-schemes check-copyright coverage snapshot slither

build:
	forge build

test:
	forge test -vvv

lint:
	yarn run lint

check-schemes:
	python3 docs/schemes.py --check
	python3 -m unittest discover -s docs -p 'test_*.py' -v

check-copyright:
	python3 scripts/check-copyright-header.py

coverage:
	forge coverage $(COVERAGE_ARGS)

snapshot:
	forge snapshot $(SNAPSHOT_ARGS)

slither:
	slither .
