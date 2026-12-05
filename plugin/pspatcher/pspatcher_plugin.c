/* Copyright (C) 2025 John Törnblom

This program is free software; you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the
Free Software Foundation; either version 3, or (at your option) any
later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program; see the file COPYING. If not, see
<http://www.gnu.org/licenses/>.  */

#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "patcher.h"
#include "plugin_api.h"


#define PAGE_MAX 65536


static const char PAGE_HEAD[] =
  "<!DOCTYPE html>\n"
  "<html><head><meta charset=\"utf-8\">"
  "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
  "<title>pspatcher</title><style>"
  "body{font-family:sans-serif;font-size:16px;max-width:40rem;margin:1.5rem auto;"
  "padding:0 1rem;color:#222}"
  "h1{font-size:1.4rem}"
  ".k{margin:1rem 0 0;color:#666;font-size:.85rem}"
  ".v{margin:.15rem 0 0;font-size:1.1rem}"
  ".note{color:#a40}"
  ".row{display:flex;justify-content:space-between;align-items:center;gap:1rem;"
  "padding:.7rem 0;border-bottom:1px solid #ddd}"
  ".name{word-break:break-word}"
  ".switch{position:relative;display:inline-block;width:46px;height:26px;flex:0 0 auto}"
  ".switch input{opacity:0;width:0;height:0}"
  ".slider{position:absolute;cursor:pointer;top:0;left:0;right:0;bottom:0;"
  "background:#ccc;border-radius:26px}"
  ".slider:before{content:\"\";position:absolute;height:20px;width:20px;left:3px;top:3px;"
  "background:#fff;border-radius:50%;transition:.15s}"
  ".switch input:checked+.slider{background:#2a7}"
  ".switch input:checked+.slider:before{transform:translateX(20px)}"
  ".actions{display:flex;gap:.75rem;align-items:center;margin-top:1.2rem}"
  "button,a.btn{font:inherit;padding:.5rem 1rem;border:0;border-radius:6px;"
  "background:#2a7;color:#fff;text-decoration:none;cursor:pointer;"
  "display:inline-flex;align-items:center;justify-content:center;box-sizing:border-box;"
  "min-width:5rem;min-height:2.7rem;text-align:center}"
  "a.btn{background:#555}"
  "button:disabled{background:#bbb;color:#eee;cursor:not-allowed}"
  "@media(max-width:600px){"
  "body{font-size:17px;margin:.75rem auto;padding:0 .75rem}"
  "h1{font-size:1.3rem}.row{padding:.8rem 0}"
  ".actions{flex-wrap:wrap}"
  "}"
  "</style></head><body><main><h1>pspatcher</h1>";

static const char PAGE_FOOT[] = "</main></body></html>";
static const char BODY_500[] = "Internal Server Error";

static pthread_t g_thread;
static int g_started;


static void*
pspatcher_thread(void* arg) {
  (void)arg;
  pspatcher_main();
  return 0;
}


static void __attribute__((constructor))
pspatcher_plugin_init(void) {
  if(pthread_create(&g_thread, 0, pspatcher_thread, 0)) {
    fprintf(stderr, "pspatcher: pthread_create failed\n");
    return;
  }
  g_started = 1;
}


static void __attribute__((destructor))
pspatcher_plugin_fini(void) {
  if(!g_started) {
    return;
  }
  pspatcher_request_stop();
  pthread_join(g_thread, 0);
}


static int
page_append(char* buf, size_t cap, size_t* len, const char* fmt, ...) {
  va_list ap;
  int n;

  if(*len >= cap) {
    return -1;
  }

  va_start(ap, fmt);
  n = vsnprintf(buf + *len, cap - *len, fmt, ap);
  va_end(ap);
  if(n < 0 || (size_t)n >= cap - *len) {
    return -1;
  }

  *len += (size_t)n;
  return 0;
}


static int
page_escape(char* buf, size_t cap, size_t* len, const char* text) {
  const char* p;

  for(p=text ? text : ""; *p; p++) {
    const char* rep;
    char one[2];

    switch(*p) {
    case '&': rep = "&amp;"; break;
    case '<': rep = "&lt;"; break;
    case '>': rep = "&gt;"; break;
    case '"': rep = "&quot;"; break;
    default:
      one[0] = *p;
      one[1] = 0;
      if(page_append(buf, cap, len, "%s", one)) {
        return -1;
      }
      continue;
    }
    if(page_append(buf, cap, len, "%s", rep)) {
      return -1;
    }
  }

  return 0;
}


static int
page_text(char* buf, size_t cap, size_t* len, const char* text) {
  if(text && text[0]) {
    return page_escape(buf, cap, len, text);
  }
  return page_append(buf, cap, len, "&mdash;");
}


static int
page_build(char* buf, size_t cap, size_t* out_len,
           const patch_state_t* state, const char* status) {
  size_t len = 0;
  int i;
  int can_apply = state->running && state->count > 0;

  if(page_append(buf, cap, &len, "%s", PAGE_HEAD)) {
    return -1;
  }
  if(page_append(buf, cap, &len, "<p class=\"k\">Title ID</p><p class=\"v\">")) {
    return -1;
  }
  if(page_text(buf, cap, &len, state->title_id)) {
    return -1;
  }
  if(page_append(buf, cap, &len, "</p><p class=\"k\">Version</p><p class=\"v\">")) {
    return -1;
  }
  if(page_text(buf, cap, &len, state->version)) {
    return -1;
  }
  if(page_append(buf, cap, &len, "</p>")) {
    return -1;
  }

  if(!state->running) {
    if(page_append(buf, cap, &len, "<p class=\"note\">No game is running.</p>")) {
      return -1;
    }
  } else if(status) {
    if(page_append(buf, cap, &len, "<p class=\"note\">%s</p>", status)) {
      return -1;
    }
  } else if(!state->count) {
    if(page_append(buf, cap, &len, "<p class=\"note\">No patches loaded.</p>")) {
      return -1;
    }
  }

  if(page_append(buf, cap, &len,
                 "<form method=\"POST\" action=\"/plugin/pspatcher\" autocomplete=\"off\">"
                 "<input type=\"hidden\" name=\"count\" value=\"%d\">",
                 state->count)) {
    return -1;
  }

  for(i=0; i<state->count; i++) {
    if(page_append(buf, cap, &len, "<div class=\"row\"><span class=\"name\">")) {
      return -1;
    }
    if(page_escape(buf, cap, &len, state->sets[i].name)) {
      return -1;
    }
    if(page_append(buf, cap, &len,
                   "</span><label class=\"switch\">"
                   "<input type=\"checkbox\" name=\"e%d\" value=\"1\" autocomplete=\"off\"%s>"
                   "<span class=\"slider\"></span></label></div>",
                   i, state->sets[i].enable ? " checked" : "")) {
      return -1;
    }
  }

  if(page_append(buf, cap, &len,
                 "<div class=\"actions\">"
                 "<button type=\"submit\" name=\"action\" value=\"apply\"%s>Apply</button>"
                 "<button type=\"submit\" name=\"action\" value=\"save\"%s>Save</button>"
                 "<a class=\"btn\" href=\"/plugin/pspatcher\">Refresh</a></div></form>%s",
                 can_apply ? "" : " disabled", can_apply ? "" : " disabled", PAGE_FOOT)) {
    return -1;
  }

  *out_len = len;
  return 0;
}


static int
post_count(const plugin_post_data_t* post) {
  char tmp[16];
  size_t n;

  for(; post; post=post->next) {
    if(!post->key || strcmp(post->key, "count") || !post->val) {
      continue;
    }
    n = post->len;
    if(!n || n >= sizeof(tmp)) {
      return -1;
    }
    memcpy(tmp, post->val, n);
    tmp[n] = 0;
    return atoi(tmp);
  }

  return -1;
}


static int
post_enabled(const plugin_post_data_t* post, int index) {
  char key[16];

  snprintf(key, sizeof(key), "e%d", index);
  for(; post; post=post->next) {
    if(!post->key || strcmp(post->key, key)) {
      continue;
    }
    return post->val && post->len && post->val[0] == '1';
  }

  return 0;
}

static int
post_value_is(const plugin_post_data_t* post, const char* key, const char* value) {
  size_t len = strlen(value);

  for(; post; post=post->next) {
    if(post->key && !strcmp(post->key, key) && post->val &&
       post->len == len && !memcmp(post->val, value, len)) {
      return 1;
    }
  }

  return 0;
}


static int
page_respond(plugin_context_t ctx, plugin_response_fn respond,
             const patch_state_t* state, const char* status) {
  plugin_response_header_t cache;
  plugin_response_header_t type;
  plugin_response_data_t resp;
  char* body;
  size_t len = 0;
  int ret;

  body = malloc(PAGE_MAX);
  if(!body || page_build(body, PAGE_MAX, &len, state, status)) {
    plugin_response_header_t err_hdr;
    plugin_response_data_t err;

    free(body);
    err_hdr.key = "Content-Type";
    err_hdr.val = "text/plain";
    err_hdr.next = 0;
    err.status = PLUGIN_HTTP_INTERNAL_SERVER_ERROR;
    err.headers = &err_hdr;
    err.body = (const uint8_t*)BODY_500;
    err.body_len = sizeof(BODY_500) - 1;
    return respond(ctx, &err);
  }

  type.key = "Content-Type";
  type.val = "text/html; charset=utf-8";
  type.next = &cache;
  cache.key = "Cache-Control";
  cache.val = "no-store";
  cache.next = 0;
  resp.status = PLUGIN_HTTP_OK;
  resp.headers = &type;
  resp.body = (const uint8_t*)body;
  resp.body_len = len;
  ret = respond(ctx, &resp);
  free(body);
  return ret;
}


const char*
pspatcher_plugin_register_url(void) {
  return "plugin/pspatcher";
}


int
pspatcher_plugin_handle_request(plugin_context_t ctx, const char* url,
                              const char* method,
                              const plugin_query_data_t* query,
                              const plugin_post_data_t* post,
                              plugin_response_fn respond) {
  patch_state_t state;
  const char* status = 0;
  int i;

  (void)query;

  if(strcmp(url, "/plugin/pspatcher") && strcmp(url, "/plugin/pspatcher/")) {
    return 1;
  }

  if(read_patches(&state)) {
    return 1;
  }

  if(!strcmp(method, PLUGIN_METHOD_POST)) {
    int posted;
    int rc;
    int save = post_value_is(post, "action", "save");

    if(state.running && state.count > 0) {
      if((posted=post_count(post)) != state.count) {
        status = "Patch list changed. Refresh and try again.";
      } else {
        for(i=0; i<state.count; i++) {
          state.sets[i].enable = post_enabled(post, i);
        }
        rc = save ? save_patches(&state) : apply_patch_state(&state);
        read_patches(&state);
        if(rc < 0) {
          status = save ? "Save failed." : "Apply failed.";
        } else if(rc > 0) {
          status = "Some patches failed.";
        } else {
          status = save ? "Patches saved." : "Patches queued.";
        }
      }
    }
  } else if(strcmp(method, PLUGIN_METHOD_GET) &&
            strcmp(method, PLUGIN_METHOD_HEAD)) {
    return 1;
  }

  return page_respond(ctx, respond, &state, status);
}
