# PB spec gate: `make -C tests/spec spec-test`. The logic lives in spec-test.sh (it also
# runs without make); see that file for what each target does.

SPEC := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))

.PHONY: spec-test spec-test-strict spec-test-stack spec-contract spec-vectors

spec-test:
	$(SPEC)/spec-test.sh

spec-test-strict:
	$(SPEC)/spec-test.sh --strict

spec-test-stack:
	$(SPEC)/spec-test.sh --stack

spec-contract:
	$(SPEC)/spec-test.sh --contract

spec-vectors:
	$(SPEC)/spec-test.sh --vectors
