V ?= v
CC ?= cc
VFLAGS ?= -ownership -prod -cc $(CC)
UIVFLAGS ?= -prod -cc $(CC)

.PHONY: all ui test check fmt clean
all: bin/decomp

bin/decomp: $(shell find analysis arm64 cmd/decomp dataindex debuginfo discover image ir libdata libid lift metadata pipeline project x86 -name '*.v') $(shell find libdata/data libid/data -type f) v.mod docs/usage.txt ir/prelude.h thirdparty/zydis/Zydis.c thirdparty/zydis/Zydis.h thirdparty/zydis/decomp_adapter.h
	mkdir -p bin
	$(V) $(VFLAGS) -o $@ cmd/decomp

ui: bin/decomp bin/decomp-ui

bin/decomp-ui: $(wildcard cmd/decomp-ui/*.v cmd/decomp-ui/*.h) v.mod
	mkdir -p bin
	$(V) $(UIVFLAGS) -o $@ cmd/decomp-ui

check:
	$(V) -ownership -check cmd/decomp
	$(V) fmt -verify analysis arm64 cmd dataindex debuginfo discover image ir libdata libid lift metadata pipeline project x86

fmt:
	$(V) fmt -w analysis arm64 cmd dataindex debuginfo discover image ir libdata libid lift metadata pipeline project x86

test:
	VEXE='$(V)' python3 tests/run.py

clean:
	rm -rf bin build
	rm -f thirdparty/zydis/Zydis.o
