#   Copyright (C) 2025 John Törnblom
#
# This file is free software; you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 3 of the License, or
# (at your option) any later version.

ifdef PS5_PAYLOAD_SDK
    include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
else
    CC ?= gcc
endif

WEBSRV_SRC := ../../src
CFLAGS += -I$(WEBSRV_SRC) -fPIC -shared -Wall -Werror
PLUGIN := pspatcher.so

all: $(PLUGIN)

install: $(PLUGIN)
	mkdir -p ../../plugin/pspatcher
	@if ! cmp -s $(PLUGIN) ../../plugin/pspatcher/$(PLUGIN) 2>/dev/null; then \
	  cp -f $(PLUGIN) ../../plugin/pspatcher/; \
	fi

$(PLUGIN): pspatcher_plugin.c main.c patcher.c tiny-json.c pt.c cr_mdbg.c
	$(CC) $(CFLAGS) -o $@ $^ -Wl,--unresolved-symbols=report-all -Wl,--warn-unresolved-symbols

clean:
	rm -f $(PLUGIN)

.PHONY: all install clean
