PS5_PAYLOAD_SDK ?= /opt/ps5-payload-sdk
VERSION ?= 2.0.22

PS5_CC := $(PS5_PAYLOAD_SDK)/bin/prospero-clang
PS5_INCDIR := $(PS5_PAYLOAD_SDK)/target/include
PS5_LIBDIR := $(PS5_PAYLOAD_SDK)/target/lib

CFLAGS := -DGARLIC_VERSION=\"$(VERSION)\" -O2 -Wall -D_BSD_SOURCE -std=gnu11 -Isrc -Ithird_party/bearssl/inc -I$(PS5_INCDIR)
SQLITE_FLAGS := -DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_THREADSAFE=0 -DSQLITE_OMIT_WAL -w
LDFLAGS := -L$(PS5_LIBDIR)
LIBS := -lkernel_sys -lkernel -lSceSystemService -lSceUserService -lSceFsInternalForVsh -lSceRegMgr -lSceNet -lSceIpmi -lSceAppInstUtil
BRAND_FILES := src/branding/fira.woff2 src/branding/favicon.svg
HOMESCREEN_FILES := src/homescreen/param.json src/homescreen/param-fullscreen.json src/homescreen/icon0.png src/homescreen/pic0.png src/homescreen/pic1.png
MARKDOWN_JS := third_party/markdown-it/markdown-it-15.2.1.min.js
I18N_FILES := $(wildcard src/i18n/*.js)
CMP_SRCS := $(wildcard src/CMP/*.c)
BEARSSL_DIR := third_party/bearssl
BEARSSL_SRCS := $(shell find $(BEARSSL_DIR)/src -name '*.c' 2>/dev/null)
BEARSSL_OBJS := $(patsubst $(BEARSSL_DIR)/src/%.c,build/bearssl/%.o,$(BEARSSL_SRCS))
BEARSSL_LIB := build/libbearssl.a
PS5_AR := $(PS5_PAYLOAD_SDK)/bin/prospero-ar
PREVIEW_DIR ?= /tmp/garlic-savemgr-ui-preview
PREVIEW_PORT ?= 8082

all: garlic-savemgr.elf

.DELETE_ON_ERROR:

src/ui.h: src/ui.html src/plugins.js examples/gta_money.js $(BRAND_FILES) $(MARKDOWN_JS) src/i18n $(I18N_FILES) Makefile
	@set -e; \
	ui_tmp=$$(mktemp); \
	example_tmp=$$(mktemp); \
	trap 'rm -f "$$ui_tmp" "$$example_tmp"' EXIT HUP INT TERM; \
	sed 's/__VERSION__/v$(VERSION)/g' $< > "$$ui_tmp"; \
	sed -i "s|branding/fira.woff2|data:font/woff2;base64,$$(base64 -w0 src/branding/fira.woff2)|g; s|branding/favicon.svg|data:image/svg+xml;base64,$$(base64 -w0 src/branding/favicon.svg)|g" "$$ui_tmp"; \
	sed -i '/^"__PLUGINS__";$$/r src/plugins.js' "$$ui_tmp"; \
	sed -i '/^"__PLUGINS__";$$/d' "$$ui_tmp"; \
	python3 -c 'import json,sys; print("const GarlicGtaMoneyPlugin = {version: 3, name: \"GTA VI · Pocket cash\", code: " + json.dumps(open(sys.argv[1], encoding="utf-8").read()) + "};")' examples/gta_money.js > "$$example_tmp"; \
	sed -i '/^"__GTA_MONEY_PLUGIN__";$$/r '"$$example_tmp" "$$ui_tmp"; \
	sed -i '/^"__GTA_MONEY_PLUGIN__";$$/d' "$$ui_tmp"; \
	sed -i '/^"__MARKDOWN_IT__";$$/r $(MARKDOWN_JS)' "$$ui_tmp"; \
	sed -i '/^"__MARKDOWN_IT__";$$/d' "$$ui_tmp"; \
	for file in $(I18N_FILES); do sed -i '/^"__I18N_DICTIONARIES__";$$/r '"$$file" "$$ui_tmp"; done; \
	sed -i '/^"__I18N_DICTIONARIES__";$$/d' "$$ui_tmp"; \
	xxd -i -n src_ui_html "$$ui_tmp" > $@

src/sqlite3.o: src/sqlite3.c
	$(PS5_CC) -O2 -D_BSD_SOURCE -std=gnu11 -I$(PS5_INCDIR) $(SQLITE_FLAGS) -c -o $@ $<

src/miniz_tinfl.o: src/miniz_tinfl.c
	$(PS5_CC) -O2 -D_BSD_SOURCE -std=gnu11 -Isrc -I$(PS5_INCDIR) -w -c -o $@ $<

# BearSSL (MIT) provides TLS for direct Google Drive uploads. The payload has no
# /dev/urandom, so its own seeders are disabled and gdrive_direct.c injects entropy.
BEARSSL_FLAGS := -O2 -std=gnu11 -D_BSD_SOURCE -I$(PS5_INCDIR) -I$(BEARSSL_DIR)/inc -I$(BEARSSL_DIR)/src \
	-DBR_USE_UNIX_TIME=1 -DBR_USE_URANDOM=0 -DBR_USE_GETENTROPY=0 -DBR_RDRAND=0 -w

build/bearssl/%.o: $(BEARSSL_DIR)/src/%.c
	@mkdir -p $(dir $@)
	@$(PS5_CC) $(BEARSSL_FLAGS) -c -o $@ $<

$(BEARSSL_DIR)/inc/bearssl.h:
	@echo "BearSSL sources missing: run 'git submodule update --init'" >&2; exit 1

$(BEARSSL_LIB): $(BEARSSL_DIR)/inc/bearssl.h $(BEARSSL_OBJS)
	@rm -f $@
	@$(PS5_AR) rcs $@ $(BEARSSL_OBJS)
	@echo "AR $@"

src/homescreen_assets.h: $(HOMESCREEN_FILES) Makefile
	xxd -i -n homescreen_param_json src/homescreen/param.json > $@
	xxd -i -n homescreen_param_fullscreen_json src/homescreen/param-fullscreen.json >> $@
	xxd -i -n homescreen_icon0_png src/homescreen/icon0.png >> $@
	xxd -i -n homescreen_pic0_png src/homescreen/pic0.png >> $@
	xxd -i -n homescreen_pic1_png src/homescreen/pic1.png >> $@

garlic-savemgr.elf: src/main.c src/garlicsaves.c src/gdrive_direct.c src/homescreen_shortcut.c src/homescreen_shortcut.h src/homescreen_assets.h src/garlicsaves.h src/garlicsaves_trust_anchors.h src/gdrive_direct.h src/gdrive_trust_anchors.h src/sfo_account.h src/file_copy.h src/plugin_write.h src/backup_retention.h src/json_escape.h src/json_file_list.h src/ui.h src/sqlite3.o src/miniz_tinfl.o $(CMP_SRCS) $(BEARSSL_LIB)
	$(PS5_CC) $(CFLAGS) $(LDFLAGS) -o $@ src/main.c src/garlicsaves.c src/gdrive_direct.c src/homescreen_shortcut.c src/miniz_tinfl.o src/sqlite3.o $(CMP_SRCS) $(BEARSSL_LIB) $(LIBS)

clean:
	rm -f garlic-savemgr.elf src/ui.h src/homescreen_assets.h src/sqlite3.o src/miniz_tinfl.o src/_ui_tmp.html
	rm -rf build/bearssl $(BEARSSL_LIB)

ui-preview: src/ui.html src/plugins.js examples/gta_money.js $(BRAND_FILES) $(MARKDOWN_JS) src/i18n $(I18N_FILES)
	mkdir -p $(PREVIEW_DIR)/branding
	cp $(BRAND_FILES) $(PREVIEW_DIR)/branding/
	sed 's/__VERSION__/local-preview/g' src/ui.html > $(PREVIEW_DIR)/index.html
	for file in $(I18N_FILES); do sed -i '/^"__I18N_DICTIONARIES__";$$/r '"$$file" $(PREVIEW_DIR)/index.html; done
	sed -i '/^"__I18N_DICTIONARIES__";$$/d' $(PREVIEW_DIR)/index.html
	sed -i '/^"__PLUGINS__";$$/r src/plugins.js' $(PREVIEW_DIR)/index.html
	sed -i '/^"__PLUGINS__";$$/d' $(PREVIEW_DIR)/index.html
	python3 -c 'import json,sys; print("const GarlicGtaMoneyPlugin = {version: 3, name: \"GTA VI · Pocket cash\", code: " + json.dumps(open(sys.argv[1], encoding="utf-8").read()) + "};")' examples/gta_money.js > $(PREVIEW_DIR)/gta-money.js
	sed -i '/^"__GTA_MONEY_PLUGIN__";$$/r $(PREVIEW_DIR)/gta-money.js' $(PREVIEW_DIR)/index.html
	sed -i '/^"__GTA_MONEY_PLUGIN__";$$/d' $(PREVIEW_DIR)/index.html
	sed -i '/^"__MARKDOWN_IT__";$$/r $(MARKDOWN_JS)' $(PREVIEW_DIR)/index.html
	sed -i '/^"__MARKDOWN_IT__";$$/d' $(PREVIEW_DIR)/index.html
	@echo "UI preview: http://127.0.0.1:$(PREVIEW_PORT)/"
	cd $(PREVIEW_DIR) && python3 -m http.server $(PREVIEW_PORT) --bind 0.0.0.0

.PHONY: all clean ui-preview
