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

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "userinfo.h"


#define REG_KEY_USERNAME   125829632
#define REG_KEY_ACCOUNT_ID 125830400
int32_t sceUserServiceGetForegroundUser(int32_t* userId);
int32_t sceUserServiceGetUserName(int32_t userId, char* name, size_t maxSize);
int32_t sceRegMgrGetStr(uint32_t key, char* value, size_t size);
int32_t sceRegMgrGetBin(uint32_t key, void* value, size_t size);


static int
b64_encode(const uint8_t* in, size_t len, char* out, size_t cap) {
  static const char table[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t need = 4 * ((len + 2) / 3) + 1;
  size_t i = 0;
  size_t j = 0;

  if(cap < need) {
    return -1;
  }

  while(i + 2 < len) {
    uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];

    out[j++] = table[(v >> 18) & 63];
    out[j++] = table[(v >> 12) & 63];
    out[j++] = table[(v >> 6) & 63];
    out[j++] = table[v & 63];
    i += 3;
  }

  if(len - i == 1) {
    uint32_t v = (uint32_t)in[i] << 16;

    out[j++] = table[(v >> 18) & 63];
    out[j++] = table[(v >> 12) & 63];
    out[j++] = '=';
    out[j++] = '=';
  } else if(len - i == 2) {
    uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);

    out[j++] = table[(v >> 18) & 63];
    out[j++] = table[(v >> 12) & 63];
    out[j++] = table[(v >> 6) & 63];
    out[j++] = '=';
  }

  out[j] = 0;
  return 0;
}


void
user_load_all(user_info_list_t* list) {
  int32_t fg_user = -1;
  char user_name[17];
  int slot;
  int active_index = -1;

  memset(list, 0, sizeof(*list));
  memset(user_name, 0, sizeof(user_name));

  if(!sceUserServiceGetForegroundUser(&fg_user) && fg_user > 0) {
    if(sceUserServiceGetUserName(fg_user, user_name, sizeof(user_name))) {
      user_name[0] = 0;
    }
    user_name[sizeof(user_name) - 1] = 0;
  }

  for(slot=0; slot<USER_INFO_MAX; slot++) {
    uint32_t off = (uint32_t)slot * 65536;
    uint8_t account_id[8];
    uint64_t account_val = 0;
    char reg_name[32];
    user_info_t* info;

    memset(reg_name, 0, sizeof(reg_name));
    memset(account_id, 0, sizeof(account_id));
    sceRegMgrGetStr(REG_KEY_USERNAME + off, reg_name, sizeof(reg_name));
    reg_name[sizeof(reg_name) - 1] = 0;
    if(!reg_name[0]) {
      continue;
    }

    info = &list->users[list->count];
    snprintf(info->name, sizeof(info->name), "%s", reg_name);
    if(active_index < 0 && user_name[0] && !strcmp(reg_name, user_name)) {
      info->active = 1;
      active_index = list->count;
    }

    sceRegMgrGetBin(REG_KEY_ACCOUNT_ID + off, account_id, sizeof(account_id));
    memcpy(&account_val, account_id, sizeof(account_val));
    if(account_val) {
      snprintf(info->psn_id, sizeof(info->psn_id),
               "%02x%02x%02x%02x%02x%02x%02x%02x",
               account_id[0], account_id[1], account_id[2], account_id[3],
               account_id[4], account_id[5], account_id[6], account_id[7]);
      b64_encode(account_id, sizeof(account_id), info->rplay_id,
                 sizeof(info->rplay_id));
    }

    list->count++;
  }

  if(active_index > 0) {
    user_info_t active = list->users[active_index];

    memmove(&list->users[1], &list->users[0],
            (size_t)active_index * sizeof(list->users[0]));
    list->users[0] = active;
  }
}
