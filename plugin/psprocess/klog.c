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
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sys/select.h>

#include "klog.h"


#define KLOG_BUFFER_SIZE (256 * 1024)
#define KLOG_READ_SIZE   4096
#define KLOG_LINE_SIZE   (16 * 1024)


static char g_klog[KLOG_BUFFER_SIZE];
static size_t g_klog_len;
static pthread_mutex_t g_klog_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_t g_klog_thread;
static int g_klog_started;
static volatile int g_klog_stop;


static void
klog_append_line(const char* line, size_t len) {
  size_t needed = len + 1;

  pthread_mutex_lock(&g_klog_lock);

  while(g_klog_len + needed > sizeof(g_klog)) {
    char* end = memchr(g_klog, '\n', g_klog_len);
    size_t drop;

    if(!end) {
      g_klog_len = 0;
      break;
    }
    drop = (size_t)(end - g_klog) + 1;
    memmove(g_klog, g_klog + drop, g_klog_len - drop);
    g_klog_len -= drop;
  }

  memcpy(g_klog + g_klog_len, line, len);
  g_klog_len += len;
  g_klog[g_klog_len++] = '\n';

  pthread_mutex_unlock(&g_klog_lock);
}


static void*
klog_reader(void* arg) {
  char data[KLOG_READ_SIZE];
  char line[KLOG_LINE_SIZE];
  size_t line_len = 0;
  int dropping_line = 0;
  int skip_lf = 0;
  int fd = -1;

  (void)arg;

  while(!g_klog_stop) {
    if(fd < 0) {
      fd = open("/dev/klog", O_RDONLY);
      if(fd < 0) {
        usleep(250000);
        continue;
      }
      line_len = 0;
      dropping_line = 0;
      skip_lf = 0;
    }

    {
      struct timeval timeout;
      fd_set input;
      int ready;

      FD_ZERO(&input);
      FD_SET(fd, &input);
      timeout.tv_sec = 0;
      timeout.tv_usec = 100000;
      ready = select(fd + 1, &input, 0, 0, &timeout);

      if(ready > 0 && FD_ISSET(fd, &input)) {
        ssize_t len = read(fd, data, sizeof(data));

        if(len > 0) {
          ssize_t i;

          for(i=0; i<len; i++) {
            unsigned char c = (unsigned char)data[i];

            if(skip_lf) {
              skip_lf = 0;
              if(c == '\n') {
                continue;
              }
            }

            if(c == '\r' || c == '\n') {
              if(!dropping_line) {
                klog_append_line(line, line_len);
              }
              line_len = 0;
              dropping_line = 0;
              skip_lf = c == '\r';
            } else if(!dropping_line) {
              if(line_len < sizeof(line)) {
                line[line_len++] = (char)c;
              } else {
                line_len = 0;
                dropping_line = 1;
              }
            }
          }
        } else if(len < 0 && errno == EINTR) {
          continue;
        } else {
          close(fd);
          fd = -1;
        }
      } else if(ready < 0 && errno != EINTR) {
        close(fd);
        fd = -1;
      }
    }
  }

  if(fd >= 0) {
    close(fd);
  }
  return 0;
}


static void __attribute__((constructor))
klog_init(void) {
  if(pthread_create(&g_klog_thread, 0, klog_reader, 0)) {
    fprintf(stderr, "psprocess: failed to start klog reader\n");
    return;
  }
  g_klog_started = 1;
}


static void __attribute__((destructor))
klog_fini(void) {
  if(!g_klog_started) {
    return;
  }
  g_klog_stop = 1;
  pthread_join(g_klog_thread, 0);
}


int
klog_snapshot(char** out, size_t* out_len) {
  char* data;

  if(!out || !out_len) {
    return -1;
  }

  pthread_mutex_lock(&g_klog_lock);
  data = malloc(g_klog_len + 1);
  if(!data) {
    pthread_mutex_unlock(&g_klog_lock);
    return -1;
  }
  memcpy(data, g_klog, g_klog_len);
  data[g_klog_len] = 0;
  *out = data;
  *out_len = g_klog_len;
  pthread_mutex_unlock(&g_klog_lock);
  return 0;
}
