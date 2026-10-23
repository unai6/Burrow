# Friendly shortcuts. Run `make` to list them.

.DEFAULT_GOAL := help
.PHONY: help install app dmg uninstall cli test deploy clean

help:
	@echo "burrow"
	@echo ""
	@echo "macOS app"
	@echo "  make install     build the app, install it in /Applications and open it"
	@echo "  make app         only build it (target/macos-app/Burrow.app)"
	@echo "  make dmg         build a .dmg to share (target/macos-app/Burrow-<version>.dmg)"
	@echo "  make uninstall   remove the app (settings and passwords stay)"
	@echo ""
	@echo "Command line and server"
	@echo "  make cli                     install the burrow command in ~/.cargo/bin"
	@echo "  make deploy HOST=user@host   build and restart the server over SSH"
	@echo "  make test                    run the tests and build the app"
	@echo "  make clean                   delete build output"

install:
	@./install.sh

app:
	@./install.sh --build

dmg:
	@./install.sh --dmg

uninstall:
	@./install.sh --uninstall

cli:
	cargo install --path . --locked

test:
	cargo test
	swift build --package-path macos

deploy:
	@deploy/update-server.sh $(HOST)

clean:
	cargo clean
	rm -rf macos/.build
