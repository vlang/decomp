V ?= v
CC ?= cc
VFLAGS ?= -ownership -prod -cc $(CC)
UIVFLAGS ?= -prod -cc $(CC)

.PHONY: all ui test check fmt clean quality-test quality-corpus quality platform-test extension-test
all: bin/decomp

bin/decomp: $(shell find analysis arm64 cmd/decomp dataindex debuginfo discover image ir libdata libid lift metadata pipeline project x86 -name '*.v') $(shell find libdata/data libid/data -type f) v.mod docs/usage.txt debuginfo/dwarf_compression.h ir/prelude.h thirdparty/zydis/Zydis.c thirdparty/zydis/Zydis.h thirdparty/zydis/decomp_adapter.h
	mkdir -p bin
	$(V) $(VFLAGS) -o $@ cmd/decomp

ui: bin/decomp bin/decomp-ui

bin/decomp-ui: $(wildcard cmd/decomp-ui/*.v cmd/decomp-ui/*.h debugger/*.v) v.mod
	mkdir -p bin
	$(V) $(UIVFLAGS) -o $@ cmd/decomp-ui

check:
	$(V) -ownership -check cmd/decomp
	$(V) fmt -verify analysis arm64 cmd dataindex debuginfo debugger discover image ir libdata libid lift metadata pipeline project x86

fmt:
	$(V) fmt -w analysis arm64 cmd dataindex debuginfo debugger discover image ir libdata libid lift metadata pipeline project x86

test:
	VEXE='$(V)' python3 tests/run.py

platform-test:
	python3 tests/platform_checks.py --v '$(V)' --cc '$(CC)' $(PLATFORM_ARGS)

extension-test:
	python3 -m unittest discover -s tests/extensions -p 'test_*.py' -v

# This harness can be validated even when a host/compiler cannot build Decomp.
quality-test:
	python3 -m unittest discover -s tests/quality -p 'test_*.py' -v

quality-corpus:
	python3 tests/quality/run.py --build-only $(QUALITY_ARGS)

quality: bin/decomp
	python3 tests/quality/run.py --decomp ./bin/decomp $(QUALITY_ARGS)

clean:
	rm -rf bin build
	rm -f thirdparty/zydis/Zydis.o
