# Makefile for runtime-policy-enforcer

PREFIX ?= /usr/local
CARGO ?= cargo
RUST_TARGET_DIR ?= target
LIBRARY_NAME = libruntime_policy_enforcer.a
SHARED_LIBRARY_NAME = libruntime_policy_enforcer.so

.PHONY: all clean test test-rust test-c install build

all: build

build:
	$(CARGO) build --release

clean:
	$(CARGO) clean
	rm -f build/test_enforcer

test: test-rust test-c

test-rust:
	$(CARGO) test

test-c: build
	mkdir -p build
	$(CC) -o build/test_enforcer tests/c_integration/test_main.c -I include -L $(RUST_TARGET_DIR)/release -lruntime_policy_enforcer -lpthread -ldl -lm
	LD_LIBRARY_PATH=$(RUST_TARGET_DIR)/release ./build/test_enforcer

install: build
	install -d $(DESTDIR)$(PREFIX)/lib
	install -d $(DESTDIR)$(PREFIX)/include/runtime-policy-enforcer
	install -m 755 $(RUST_TARGET_DIR)/release/$(SHARED_LIBRARY_NAME) $(DESTDIR)$(PREFIX)/lib/
	install -m 644 $(RUST_TARGET_DIR)/release/$(LIBRARY_NAME) $(DESTDIR)$(PREFIX)/lib/
	install -m 644 include/runtime-policy-enforcer/enforcer.h $(DESTDIR)$(PREFIX)/include/runtime-policy-enforcer/
