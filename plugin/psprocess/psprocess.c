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

#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sys/sysctl.h>

#include "plugin_api.h"
#include "userinfo.h"


#define PAGE_MAX (256 * 1024)
#define PROC_MAX 1024
#define PROC_NAME_MAX 64
#define KINFO_PID_OFF 72
#define KINFO_NAME_OFF 447


static const char PAGE_HEAD[] =
  "<!DOCTYPE html>\n"
  "<html><head><meta charset=\"utf-8\">"
  "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
  "<title>psprocess</title><style>"
  "body{font-family:sans-serif;max-width:40rem;margin:1.5rem auto;padding:0 1rem;color:#222}"
  "h1{font-size:1.4rem}"
  ".note{color:#a40}"
  ".ok{color:#173}"
  ".row,.head{display:grid;grid-template-columns:minmax(0,1fr) 5.5rem auto;"
  "gap:.75rem;align-items:center;padding:.55rem 0;border-bottom:1px solid #ddd}"
  ".head{color:#666;font-size:.85rem;border-bottom:1px solid #bbb}"
  ".name{word-break:break-word}"
  ".self{color:#666}"
  ".pid{font-variant-numeric:tabular-nums}"
  ".frame{border:1px solid #ddd;border-radius:8px;padding:0 1rem .6rem;margin:1rem 0 0}"
  ".frame h2{font-size:1.05rem;margin:.9rem 0 .2rem}"
  ".k{margin:.7rem 0 0;color:#666;font-size:.85rem}"
  ".v{margin:.15rem 0 0;font-size:1.05rem;word-break:break-all}"
  ".sysrow{display:flex;justify-content:space-between;align-items:center;gap:1rem;"
  "padding:.7rem 0;border-bottom:1px solid #ddd}"
  ".switch{position:relative;display:inline-block;width:46px;height:26px;flex:0 0 auto}"
  ".switch input{opacity:0;width:0;height:0}"
  ".slider{position:absolute;cursor:pointer;top:0;left:0;right:0;bottom:0;"
  "background:#ccc;border-radius:26px}"
  ".slider:before{content:\"\";position:absolute;height:20px;width:20px;left:3px;top:3px;"
  "background:#fff;border-radius:50%;transition:.15s}"
  ".switch input:checked+.slider{background:#2a7}"
  ".switch input:checked+.slider:before{transform:translateX(20px)}"
  ".actions{display:flex;gap:.75rem;align-items:center;margin-top:1.2rem}"
  "button,a.btn{font:inherit;padding:.4rem .9rem;border:0;border-radius:6px;"
  "background:#a33;color:#fff;text-decoration:none;cursor:pointer}"
  "button.refresh,a.btn{background:#555}"
  "button:disabled{background:#bbb;color:#eee;cursor:not-allowed}"
  "</style></head><body><main><h1>psprocess</h1>";

static const char PAGE_FOOT[] = "</main></body></html>";
static const char BODY_500[] = "Internal Server Error";


typedef struct proc_entry {
  pid_t pid;
  char name[PROC_NAME_MAX];
} proc_entry_t;


static const char* const SYSTEM_PROCESS_NAMES[] = {
  "mini-syscore.elf",
  "fs_cleaner.elf",
  "SceSysAvControl.elf",
  "SceSysCore.elf",
  "orbis_audiod.elf",
  "AgcCompositor.elf",
};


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


static void
proc_copy_name(char* dst, const uint8_t* entry, int structsize) {
  int avail;
  int i;

  dst[0] = 0;
  if(structsize <= KINFO_NAME_OFF) {
    return;
  }

  avail = structsize - KINFO_NAME_OFF;
  if(avail > PROC_NAME_MAX - 1) {
    avail = PROC_NAME_MAX - 1;
  }

  for(i=0; i<avail; i++) {
    char c = (char)entry[KINFO_NAME_OFF + i];
    if(!c) {
      break;
    }
    dst[i] = c;
  }
  dst[i] = 0;
}


static int
proc_cmp(const void* a, const void* b) {
  const proc_entry_t* pa = a;
  const proc_entry_t* pb = b;

  if(pa->pid < pb->pid) {
    return -1;
  }
  if(pa->pid > pb->pid) {
    return 1;
  }
  return 0;
}


static int
proc_list(proc_entry_t* out, int cap, int* count, int* truncated) {
  int mib[4] = {1, 14, 8, 0};
  size_t buf_size;
  uint8_t* buf;
  uint8_t* ptr;
  uint8_t* end;
  int n = 0;

  *count = 0;
  *truncated = 0;

  if(sysctl(mib, 4, 0, &buf_size, 0, 0)) {
    return -1;
  }

  buf = malloc(buf_size);
  if(!buf) {
    return -1;
  }

  if(sysctl(mib, 4, buf, &buf_size, 0, 0)) {
    free(buf);
    return -1;
  }

  end = buf + buf_size;
  for(ptr=buf; ptr + sizeof(int) <= end;) {
    int ki_structsize = *(int*)ptr;
    pid_t ki_pid;
    int i;

    if(ki_structsize < (int)sizeof(int) || ptr + ki_structsize > end) {
      break;
    }

    if(ki_structsize >= KINFO_PID_OFF + (int)sizeof(pid_t)) {
      ki_pid = *(pid_t*)&ptr[KINFO_PID_OFF];
      if(ki_pid > 0) {
        for(i=0; i<n; i++) {
          if(out[i].pid == ki_pid) {
            ki_pid = 0;
            break;
          }
        }
        if(ki_pid > 0) {
          if(n >= cap) {
            *truncated = 1;
          } else {
            out[n].pid = ki_pid;
            proc_copy_name(out[n].name, ptr, ki_structsize);
            n++;
          }
        }
      }
    }

    ptr += ki_structsize;
  }

  free(buf);
  qsort(out, (size_t)n, sizeof(out[0]), proc_cmp);
  *count = n;
  return 0;
}


static int
post_pid(const plugin_post_data_t* post, pid_t* pid) {
  char tmp[32];
  char* end = 0;
  long value;
  size_t n;

  for(; post; post=post->next) {
    if(!post->key || strcmp(post->key, "pid") || !post->val) {
      continue;
    }
    n = post->len;
    if(!n || n >= sizeof(tmp)) {
      return -1;
    }
    memcpy(tmp, post->val, n);
    tmp[n] = 0;
    value = strtol(tmp, &end, 10);
    if(!end || *end || value <= 0 || value > 2147483647L) {
      return -1;
    }
    *pid = (pid_t)value;
    return 0;
  }

  return -1;
}


static int
query_flag(const plugin_query_data_t* query, const char* key, const char* value) {
  size_t len = strlen(value);

  for(; query; query=query->next) {
    if(query->key && !strcmp(query->key, key) && query->val &&
       query->len == len && !memcmp(query->val, value, len)) {
      return 1;
    }
  }

  return 0;
}


static int
proc_shown(const char* name, int show_system) {
  size_t len;
  size_t i;

  if(show_system) {
    return 1;
  }
  if(!name || !name[0]) {
    return 0;
  }
  len = strlen(name);
  if(len < 4 || strcmp(name + len - 4, ".elf")) {
    return 0;
  }
  for(i=0; i<sizeof(SYSTEM_PROCESS_NAMES)/sizeof(SYSTEM_PROCESS_NAMES[0]); i++) {
    if(!strcmp(name, SYSTEM_PROCESS_NAMES[i])) {
      return 0;
    }
  }
  return 1;
}


static int
page_field(char* buf, size_t cap, size_t* len, const char* label, const char* value) {
  if(page_append(buf, cap, len, "<p class=\"k\">%s</p><p class=\"v\">", label)) {
    return -1;
  }
  if(page_text(buf, cap, len, value)) {
    return -1;
  }
  return page_append(buf, cap, len, "</p>");
}


static int
page_build(char* buf, size_t cap, size_t* out_len, pid_t self,
           const user_info_t* user, const proc_entry_t* procs, int count,
           int truncated, int show_system, const char* status, int status_ok) {
  size_t len = 0;
  int i;
  int shown = 0;

  for(i=0; i<count; i++) {
    if(proc_shown(procs[i].name, show_system)) {
      shown++;
    }
  }

  if(page_append(buf, cap, &len, "%s", PAGE_HEAD)) {
    return -1;
  }

  if(status && status[0]) {
    if(page_append(buf, cap, &len, "<p class=\"%s\">", status_ok ? "ok" : "note")) {
      return -1;
    }
    if(page_escape(buf, cap, &len, status)) {
      return -1;
    }
    if(page_append(buf, cap, &len, "</p>")) {
      return -1;
    }
    if(status_ok &&
       page_append(buf, cap, &len,
                   "<script>setTimeout(function(){"
                   "location.replace(\"/plugin/psprocess%s\");},1000);</script>",
                   show_system ? "?system=1" : "")) {
      return -1;
    }
  }

  if(user->present) {
    if(page_append(buf, cap, &len, "<section class=\"frame\">")) {
      return -1;
    }
    if(page_field(buf, cap, &len, "User", user->name)) {
      return -1;
    }
    if(page_field(buf, cap, &len, "PSNId",
                  user->psn_id[0] ? user->psn_id : "none")) {
      return -1;
    }
    if(page_field(buf, cap, &len, "RPlayId",
                  user->rplay_id[0] ? user->rplay_id : "none")) {
      return -1;
    }
    if(page_append(buf, cap, &len, "</section>")) {
      return -1;
    }
  }

  if(page_append(buf, cap, &len,
                 "<form method=\"GET\" action=\"/plugin/psprocess\" class=\"actions\">"
                 "<button type=\"submit\" class=\"refresh\">Refresh</button>%s"
                 "</form><section class=\"frame\"><h2>Processes</h2>"
                 "<form method=\"GET\" action=\"/plugin/psprocess\" class=\"sysrow\">"
                 "<span>Show system processes</span>"
                 "<label class=\"switch\">"
                 "<input type=\"checkbox\" name=\"system\" value=\"1\" "
                 "onchange=\"this.form.submit()\"%s>"
                 "<span class=\"slider\"></span></label></form>"
                 "<p class=\"note\">%d process%s%s</p>",
                 show_system ? "<input type=\"hidden\" name=\"system\" value=\"1\">" : "",
                 show_system ? " checked" : "",
                 shown, shown == 1 ? "" : "es",
                 truncated ? " (list truncated)" : "")) {
    return -1;
  }

  if(page_append(buf, cap, &len,
                 "<div class=\"head\"><span>Name</span><span>PID</span><span></span></div>")) {
    return -1;
  }

  for(i=0; i<count; i++) {
    int mine = procs[i].pid == self;

    if(!proc_shown(procs[i].name, show_system)) {
      continue;
    }

    if(cap - len < 768) {
      if(page_append(buf, cap, &len, "<p class=\"note\">List truncated.</p>")) {
        return -1;
      }
      break;
    }

    if(page_append(buf, cap, &len, "<div class=\"row\"><span class=\"name%s\">",
                   mine ? " self" : "")) {
      return -1;
    }
    if(page_text(buf, cap, &len, procs[i].name)) {
      return -1;
    }
    if(mine && page_append(buf, cap, &len, " (this process)")) {
      return -1;
    }
    if(page_append(buf, cap, &len, "</span><span class=\"pid\">%d</span>",
                   (int)procs[i].pid)) {
      return -1;
    }
    if(page_append(buf, cap, &len,
                   "<form method=\"POST\" action=\"/plugin/psprocess\">"
                   "<input type=\"hidden\" name=\"pid\" value=\"%d\">%s"
                   "<button type=\"submit\" onclick=\"return confirm('Kill this process?')\"%s>"
                   "Kill</button></form></div>",
                   (int)procs[i].pid,
                   show_system ? "<input type=\"hidden\" name=\"system\" value=\"1\">" : "",
                   mine ? " disabled" : "")) {
      return -1;
    }
  }

  if(page_append(buf, cap, &len, "</section>%s", PAGE_FOOT)) {
    return -1;
  }

  *out_len = len;
  return 0;
}


static int
page_error(plugin_context_t ctx, plugin_response_fn respond) {
  plugin_response_header_t hdr;
  plugin_response_data_t resp;

  hdr.key = "Content-Type";
  hdr.val = "text/plain";
  hdr.next = 0;
  resp.status = PLUGIN_HTTP_INTERNAL_SERVER_ERROR;
  resp.headers = &hdr;
  resp.body = (const uint8_t*)BODY_500;
  resp.body_len = sizeof(BODY_500) - 1;
  return respond(ctx, &resp);
}


static int
page_respond(plugin_context_t ctx, plugin_response_fn respond,
             pid_t self, const user_info_t* user, const proc_entry_t* procs,
             int count, int truncated, int show_system, const char* status,
             int status_ok) {
  plugin_response_header_t cache;
  plugin_response_header_t type;
  plugin_response_data_t resp;
  char* body;
  size_t len = 0;
  int ret;

  body = malloc(PAGE_MAX);
  if(!body || page_build(body, PAGE_MAX, &len, self, user, procs, count,
                         truncated, show_system, status, status_ok)) {
    free(body);
    return page_error(ctx, respond);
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
psprocess_plugin_register_url(void) {
  return "plugin/psprocess";
}


int
psprocess_plugin_handle_request(plugin_context_t ctx, const char* url,
                                const char* method,
                                const plugin_query_data_t* query,
                                const plugin_post_data_t* post,
                                plugin_response_fn respond) {
  proc_entry_t* procs;
  user_info_t user;
  pid_t self = getpid();
  pid_t target = 0;
  int count = 0;
  int truncated = 0;
  int status_ok = 0;
  int show_system;
  char status[160];
  int listed;

  status[0] = 0;
  show_system = query_flag(query, "system", "1") ||
                query_flag((const plugin_query_data_t*)post, "system", "1");

  if(strcmp(url, "/plugin/psprocess") && strcmp(url, "/plugin/psprocess/")) {
    return 1;
  }

  if(!strcmp(method, PLUGIN_METHOD_POST)) {
    if(post_pid(post, &target)) {
      snprintf(status, sizeof(status), "Missing process id.");
    } else if(target == self) {
      snprintf(status, sizeof(status), "This process cannot be killed.");
    } else if(kill(target, SIGKILL)) {
      snprintf(status, sizeof(status), "Failed to kill process %d (%s).",
               (int)target, strerror(errno));
    } else {
      snprintf(status, sizeof(status), "Killed process %d.", (int)target);
      status_ok = 1;
    }
  } else if(strcmp(method, PLUGIN_METHOD_GET) &&
            strcmp(method, PLUGIN_METHOD_HEAD)) {
    return 1;
  }

  procs = calloc(PROC_MAX, sizeof(proc_entry_t));
  if(!procs) {
    return page_error(ctx, respond);
  }

  listed = proc_list(procs, PROC_MAX, &count, &truncated);
  if(listed) {
    snprintf(status, sizeof(status), "Failed to list processes.");
    status_ok = 0;
    count = 0;
  }

  user_load(&user);

  {
    int ret = page_respond(ctx, respond, self, &user, procs, count, truncated,
                           show_system, status, status_ok);
    free(procs);
    return ret;
  }
}
