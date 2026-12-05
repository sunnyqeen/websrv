#   Copyright (C) 2025 John Törnblom
#
# This file is free software; you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 3 of the License, or
# (at your option) any later version.

ifdef PS5_PAYLOAD_SDK
    include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
    LDFLAGS += -lSceUserService -lSceRegMgr
else
    CC ?= gcc
endif

WEBSRV_SRC := ../../src
CFLAGS += -I$(WEBSRV_SRC) -fPIC -shared -Wall -Werror
PLUGIN := psprocess.so

all: $(PLUGIN)

install: $(PLUGIN)
	mkdir -p ../../plugin/psprocess
	@if ! cmp -s $(PLUGIN) ../../plugin/psprocess/$(PLUGIN) 2>/dev/null; then \
	  cp -f $(PLUGIN) ../../plugin/psprocess/; \
	fi

$(PLUGIN): psprocess.c userinfo.c klog.c
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

clean:
	rm -f $(PLUGIN)

.PHONY: all install clean
