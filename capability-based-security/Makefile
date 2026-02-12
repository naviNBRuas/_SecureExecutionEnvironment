PREFIX ?= /usr/local
LIBDIR ?= $(PREFIX)/lib
INCLUDEDIR ?= $(PREFIX)/include

.PHONY: all clean test install uninstall

all:
	cargo build --release

clean:
	cargo clean
	rm -rf build/generated

test:
	cargo test

test-unit:
	cargo test --lib

test-caps:
	# Requires root or capability setup
	cargo test -- --ignored

install: all
	install -d $(DESTDIR)$(LIBDIR)
	install -d $(DESTDIR)$(INCLUDEDIR)/capability-based-security
	install -m 755 target/release/libcapability_security.so $(DESTDIR)$(LIBDIR)/libcapability_security.so
	install -m 644 target/release/libcapability_security.a $(DESTDIR)$(LIBDIR)/libcapability_security.a
	install -m 644 include/capability-based-security/caps.h $(DESTDIR)$(INCLUDEDIR)/capability-based-security/caps.h

uninstall:
	rm -f $(DESTDIR)$(LIBDIR)/libcapability_security.so
	rm -f $(DESTDIR)$(LIBDIR)/libcapability_security.a
	rm -rf $(DESTDIR)$(INCLUDEDIR)/capability-based-security
