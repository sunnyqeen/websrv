#ifndef PATCHER_H
#define PATCHER_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define PATCH_NAME_MAX 96
#define PATCH_ID_MAX 16
#define PATCH_VER_MAX 32
#define PATCH_MAX_SETS 256

/* One patchset from the loaded patch file.
 * enable is 1 when the patchset should be applied.
 * defined is 1 when the file already has an "enable" field.
 * A patchset with no "enable" field is left unchanged until it is turned on. */
typedef struct patch_set_state {
    char name[PATCH_NAME_MAX];
    int enable;
    int defined;
} patch_set_state_t;

/* Snapshot of the patch file for the game currently being watched. */
typedef struct patch_state {
    char title_id[PATCH_ID_MAX];
    char version[PATCH_VER_MAX];
    int running;
    int count;
    patch_set_state_t sets[PATCH_MAX_SETS];
} patch_state_t;

const void* load_json_patch(char* buf);
void free_json_patch(void);
const char* get_app_id(void);
const char* get_name(void);
const char* get_app_version(void);
int get_firstload_delay(void);
int get_engine(void);
int get_debug_level(void);
int apply_patches(pid_t pid);

int get_target_module_address(pid_t pid, const char* mname, size_t* maddr);
int map_target_process_memory(pid_t pid, size_t maddr, size_t offset, size_t size);
int read_target_process_memory(pid_t pid, size_t maddr, size_t offset, uint8_t* buf, size_t size);
int write_target_process_memory(pid_t pid, size_t maddr, size_t offset, const uint8_t* buf, size_t size);

/* Copy the loaded patchsets into @p out. Returns 0, or -1 if nothing is loaded. */
int read_patch_state(patch_state_t* out);

/* Update enable flags in the loaded document without writing it to disk. */
int update_patch_state(const patch_state_t* in);

/* Rewrite @p path from the loaded document, using enable flags in @p in, then reload it. */
int update_patch_file(const patch_state_t* in, const char* path);

/* Read the patches of the game being watched. @p out->running is 0 when no game is watched. */
int read_patches(patch_state_t* out);

/* Queue enable flags for the monitor thread to apply in memory and in the game process. */
int apply_patch_state(const patch_state_t* in);

/* Write enable flags from @p in back to the patch file without applying them. */
int save_patches(const patch_state_t* in);

/* Monitor app launches. Returns when pspatcher_request_stop is called. */
int pspatcher_main(void);
void pspatcher_request_stop(void);

#endif
