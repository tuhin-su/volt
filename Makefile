PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
SHAREDIR ?= $(PREFIX)/share/volt

# Auto-detect whether sudo is needed for destination directories
SUDO ?= $(shell \
	dir="$(DESTDIR)$(BINDIR)"; \
	while [ ! -d "$$dir" ] && [ "$$dir" != "/" ] && [ "$$dir" != "." ]; do \
		dir=$$(dirname "$$dir"); \
	done; \
	if [ -w "$$dir" ] || [ "$$(id -u)" = "0" ]; then \
		echo ""; \
	else \
		if command -v sudo >/dev/null 2>&1; then echo "sudo"; fi; \
	fi \
)

.PHONY: all build release install uninstall test clean help doctor

all: release

help:
	@echo "⚡ VOLT Build & Installation Targets:"
	@echo "  make release          Compile optimized release binary (target/release/volt)"
	@echo "  make build            Compile debug binary (target/debug/volt)"
	@echo "  make install          Build & install to $(PREFIX)/bin + $(SHAREDIR)/profiles + setcap"
	@echo "  make doctor           Run host dependency & KVM/namespace readiness check"
	@echo "  make test             Run cargo test suite"
	@echo "  make uninstall        Remove installed binary & hardware profiles"
	@echo "  make clean            Clean Cargo build artifacts"
	@echo ""
	@echo "User-local install:     PREFIX=\$$HOME/.local make install"
	@echo "Full CLI help & guide:  ./target/release/volt --help  |  ./target/release/volt guide"

doctor:
	@cargo run --quiet --offline -- doctor

build:
	cargo build

release:
	cargo build --release

test:
	cargo test

install:
	@if [ ! -f volt ]; then \
		if [ -n "$$SUDO_USER" ] && [ "$$SUDO_USER" != "root" ]; then \
			echo "⚡ Compiling release binary as user '$$SUDO_USER'..."; \
			sudo -u "$$SUDO_USER" env "PATH=$$PATH" cargo build --release; \
		elif [ "$$(id -u)" != "0" ]; then \
			echo "⚡ Compiling release binary as current user..."; \
			cargo build --release; \
		elif [ ! -f target/release/volt ]; then \
			echo "⚡ Compiling release binary..."; \
			cargo build --release; \
		fi; \
	fi
	@BIN_SRC=$$(if [ -f volt ]; then echo "volt"; else echo "target/release/volt"; fi); \
	if [ ! -f "$$BIN_SRC" ]; then \
		echo "❌ Error: Could not locate compiled 'volt' binary at '$$BIN_SRC'"; \
		exit 1; \
	fi; \
	echo "⚡ Installing $$BIN_SRC to $(DESTDIR)$(BINDIR)/volt..."; \
	$(SUDO) install -d $(DESTDIR)$(BINDIR); \
	$(SUDO) install -m 755 "$$BIN_SRC" $(DESTDIR)$(BINDIR)/volt; \
	$(SUDO) install -d $(DESTDIR)$(SHAREDIR)/profiles; \
	if [ -d profiles ]; then \
		$(SUDO) cp -r profiles/*.json $(DESTDIR)$(SHAREDIR)/profiles/ 2>/dev/null || true; \
		$(SUDO) chmod -R 644 $(DESTDIR)$(SHAREDIR)/profiles/*.json 2>/dev/null || true; \
		$(SUDO) chmod 755 $(DESTDIR)$(SHAREDIR)/profiles; \
	fi; \
	echo "✓ Successfully installed volt binary to $(DESTDIR)$(BINDIR)/volt"; \
	echo "✓ Successfully installed hardware profiles to $(DESTDIR)$(SHAREDIR)/profiles"; \
	if command -v setcap >/dev/null 2>&1; then \
		$(SUDO) setcap cap_net_raw,cap_net_admin+eip $(DESTDIR)$(BINDIR)/volt 2>/dev/null && \
		echo "✓ Granted CAP_NET_RAW capabilities to $(DESTDIR)$(BINDIR)/volt" || true; \
		TCPDUMP_BIN=$$(command -v tcpdump 2>/dev/null || true); \
		if [ -n "$$TCPDUMP_BIN" ] && [ -x "$$TCPDUMP_BIN" ]; then \
			$(SUDO) setcap cap_net_raw,cap_net_admin+eip "$$TCPDUMP_BIN" 2>/dev/null && \
			echo "✓ Granted CAP_NET_RAW to $$TCPDUMP_BIN (enables rootless always-on PCAP capture)" || true; \
		fi; \
	fi

uninstall:
	@echo "🗑️ Uninstalling VOLT..."
	@if [ -f $(DESTDIR)$(BINDIR)/volt ]; then \
		$(SUDO) rm -f $(DESTDIR)$(BINDIR)/volt && echo "✓ Removed $(DESTDIR)$(BINDIR)/volt"; \
	fi
	@if [ -d $(DESTDIR)$(SHAREDIR) ]; then \
		$(SUDO) rm -rf $(DESTDIR)$(SHAREDIR) && echo "✓ Removed $(DESTDIR)$(SHAREDIR)"; \
	fi
	@echo "✅ VOLT uninstalled successfully."

clean:
	cargo clean
