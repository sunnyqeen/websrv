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

#pragma once

#define USER_INFO_MAX 16

typedef struct user_info {
  int active;
  char name[32];
  char psn_id[32];
  char rplay_id[24];
} user_info_t;


typedef struct user_info_list {
  int count;
  user_info_t users[USER_INFO_MAX];
} user_info_list_t;


/* Load all registered users, with the foreground user first when present. */
void user_load_all(user_info_list_t* list);
