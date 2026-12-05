/* Copyright (C) 2025 Sunny Qeen
   Copyright (C) 2024 John Törnblom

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

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "plugin_api.h"


#define HWMONITOR_BODY_MAX 8192
#define SOC_SENSOR_MAX 64

int sceKernelGetCpuTemperature(int *);
int sceKernelGetSocSensorTemperature(int, int *);

static const char HTML_HEADER[] =
  "<!DOCTYPE html>\r\n"
  "<html>\r\n"
  "<head>\r\n"
  "<meta charset=\"utf-8\">\r\n"
  "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\r\n"
  "<meta http-equiv=\"refresh\" content=\"2\">\r\n"
  "<title>HWMonitor</title>\r\n"
  "<style>"
  "body{font-family:sans-serif;font-size:16px;max-width:40rem;margin:1.5rem auto;"
  "padding:0 1rem;color:#222}"
  "button{font:inherit;padding:.55rem 1rem;display:inline-flex;align-items:center;"
  "justify-content:center;box-sizing:border-box;min-width:5rem;min-height:2.7rem;"
  "text-align:center}"
  "@media(max-width:600px){body{font-size:18px;margin:.75rem auto;padding:0 .75rem}"
  "}"
  "</style>\r\n"
  "</head>\r\n"
  "<body>\r\n"
  "<h1>HWMonitor</h1>\r\n";

static const char HTML_FOOTER[] =
  "</body>\r\n"
  "</html>\r\n";

static const char BODY_500[] = "Internal Server Error";


static int
hwmonitor_append(char* buf, size_t cap, size_t* len, const char* fmt, ...) {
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
hwmonitor_wants_json(const plugin_query_data_t* query) {
  for(; query; query=query->next) {
    if(query->key && !strcmp(query->key, "fmt") &&
       query->val && !strcmp((const char*)query->val, "json")) {
      return 1;
    }
  }

  return 0;
}


static int
hwmonitor_build_json(char* buf, size_t cap, size_t* out_len,
                     int cpu, const int* soc, int soc_count) {
  size_t len = 0;
  int i;
  int first = 1;

  if(hwmonitor_append(buf, cap, &len, "{")) {
    return -1;
  }

  if(cpu > 0) {
    if(hwmonitor_append(buf, cap, &len, "\"cpu_temperature\":%d", cpu)) {
      return -1;
    }
    first = 0;
  }

  if(soc_count > 0) {
    if(!first && hwmonitor_append(buf, cap, &len, ",")) {
      return -1;
    }
    if(hwmonitor_append(buf, cap, &len, "\"soc_temperature\":[")) {
      return -1;
    }
    for(i=0; i<soc_count; i++) {
      if(hwmonitor_append(buf, cap, &len, "%s%d", i ? "," : "", soc[i])) {
        return -1;
      }
    }
    if(hwmonitor_append(buf, cap, &len, "]")) {
      return -1;
    }
  }

  if(hwmonitor_append(buf, cap, &len, "}")) {
    return -1;
  }

  *out_len = len;
  return 0;
}


static int
hwmonitor_soc_average(const int* soc, int soc_count) {
  int i;
  int sum = 0;

  for(i=0; i<soc_count; i++) {
    sum += soc[i];
  }

  return (sum + soc_count / 2) / soc_count;
}


static int
hwmonitor_show_sensors(const plugin_query_data_t* query) {
  for(; query; query=query->next) {
    if(query->key && !strcmp(query->key, "sensors") &&
       query->val && !strcmp((const char*)query->val, "1")) {
      return 1;
    }
  }

  return 0;
}


static int
hwmonitor_build_html(char* buf, size_t cap, size_t* out_len,
                     int cpu, const int* soc, int soc_count, int show_sensors) {
  size_t len = 0;
  int i;

  if(hwmonitor_append(buf, cap, &len, "%s", HTML_HEADER)) {
    return -1;
  }

  if(cpu > 0) {
    if(hwmonitor_append(buf, cap, &len,
                        "<p>CPU Temperature: %d&deg;C %d&deg;F</p>\r\n",
                        cpu, cpu * 18 / 10 + 32)) {
      return -1;
    }
  }

  if(soc_count > 0) {
    int avg = hwmonitor_soc_average(soc, soc_count);

    if(hwmonitor_append(buf, cap, &len,
                        "<p>SOC Temperature: %d&deg;C %d&deg;F</p>\r\n",
                        avg, avg * 18 / 10 + 32)) {
      return -1;
    }
    if(show_sensors) {
      if(hwmonitor_append(buf, cap, &len,
                          "<form method=\"GET\" action=\"\">"
                          "<button type=\"submit\">Hide all sensors</button>"
                          "</form>\r\n")) {
        return -1;
      }
      for(i=0; i<soc_count; i++) {
        if(hwmonitor_append(buf, cap, &len,
                            "<p>&emsp;[S%02d]: %d&deg;C %d&deg;F</p>\r\n",
                            i + 1, soc[i], soc[i] * 18 / 10 + 32)) {
          return -1;
        }
      }
    } else if(hwmonitor_append(buf, cap, &len,
                               "<form method=\"GET\" action=\"\">"
                               "<button type=\"submit\" name=\"sensors\" value=\"1\">"
                               "Show all sensors</button></form>\r\n")) {
      return -1;
    }
  }

  if(hwmonitor_append(buf, cap, &len, "%s", HTML_FOOTER)) {
    return -1;
  }

  *out_len = len;
  return 0;
}


const char*
hwmonitor_plugin_register_url(void) {
  return "plugin/hwmonitor";
}


int
hwmonitor_plugin_handle_request(plugin_context_t ctx, const char* url,
                                const char* method,
                                const plugin_query_data_t* query,
                                const plugin_post_data_t* post,
                                plugin_response_fn respond) {
  plugin_response_header_t hdr;
  plugin_response_data_t resp;
  char body[HWMONITOR_BODY_MAX];
  int cpu = 0;
  int soc[SOC_SENSOR_MAX];
  int soc_count;
  int json;
  size_t len = 0;
  const char* mime;
  const uint8_t* payload;
  size_t payload_len;
  int status;

  (void)url;
  (void)post;

  if(strcmp(method, PLUGIN_METHOD_GET) &&
     strcmp(method, PLUGIN_METHOD_HEAD)) {
    return 1;
  }

  memset(soc, 0, sizeof(soc));
  sceKernelGetCpuTemperature(&cpu);
  for(soc_count=0; soc_count<SOC_SENSOR_MAX; soc_count++) {
    if(sceKernelGetSocSensorTemperature(soc_count, soc + soc_count)) {
      break;
    }
  }

  json = hwmonitor_wants_json(query);
  if(json) {
    if(hwmonitor_build_json(body, sizeof(body), &len, cpu, soc, soc_count)) {
      mime = "text/plain";
      payload = (const uint8_t*)BODY_500;
      payload_len = sizeof(BODY_500) - 1;
      status = PLUGIN_HTTP_INTERNAL_SERVER_ERROR;
    } else {
      mime = "application/json";
      payload = (const uint8_t*)body;
      payload_len = len;
      status = PLUGIN_HTTP_OK;
    }
  } else if(hwmonitor_build_html(body, sizeof(body), &len, cpu, soc, soc_count,
                                 hwmonitor_show_sensors(query))) {
    mime = "text/plain";
    payload = (const uint8_t*)BODY_500;
    payload_len = sizeof(BODY_500) - 1;
    status = PLUGIN_HTTP_INTERNAL_SERVER_ERROR;
  } else {
    mime = "text/html";
    payload = (const uint8_t*)body;
    payload_len = len;
    status = PLUGIN_HTTP_OK;
  }

  hdr.key = "Content-Type";
  hdr.val = mime;
  hdr.next = 0;
  resp.status = status;
  resp.headers = &hdr;
  resp.body = payload;
  resp.body_len = payload_len;
  return respond(ctx, &resp);
}
