#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdarg.h>
#include <ps5/kernel.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <sys/time.h>
#include <sys/mman.h>
#include <sys/ptrace.h>

#include "patcher.h"
#include "pt.h"
#include "cr_mdbg.h"

#define APP_VERSION "1.2"
#define PAYLOAD_NAME "pspatcher.elf"

#define ENGINE_MDBG   0
#define ENGINE_PTRACE 1

typedef struct notify_request
{
    char unused[45];
    char message[3075];
} notify_request_t;

typedef struct app_info
{
    uint32_t app_id;
    uint64_t unknown1;
    char title_id[14];
    char unknown2[0x3c];
} app_info_t;

extern int sceKernelSendNotificationRequest(int, notify_request_t *, size_t, int);
extern int sceKernelGetAppInfo(pid_t pid, app_info_t *info);

void notify(const char *fmt, ...)
{
    notify_request_t req = {};
    va_list args;
    va_start(args, fmt);
    vsnprintf(req.message, sizeof(req.message) - 1, fmt, args);
    va_end(args);
    sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
    printf("[NOTIFY] %s\n", req.message);
}

// from john-tornblom
static pid_t find_pid(const char *name)
{
    int mib[4] = {1, 14, 8, 0};
    pid_t mypid = getpid();
    pid_t pid = -1;
    size_t buf_size;
    uint8_t *buf;

    if (sysctl(mib, 4, 0, &buf_size, 0, 0))
    {
        return -1;
    }

    if (!(buf = malloc(buf_size)))
    {
        return -1;
    }

    if (sysctl(mib, 4, buf, &buf_size, 0, 0))
    {
        free(buf);
        return -1;
    }

    for (uint8_t *ptr = buf; ptr < (buf + buf_size);)
    {
        int ki_structsize = *(int *)ptr;
        pid_t ki_pid = *(pid_t *)&ptr[72];
        char *ki_tdname = (char *)&ptr[447];

        ptr += ki_structsize;
        if (!strcmp(name, ki_tdname) && ki_pid != mypid)
        {
            pid = ki_pid;
        }
    }

    free(buf);

    return pid;
}

static char *read_txt_file(const char *path, size_t size)
{
    int fd = open(path, O_RDONLY);
    if (fd != -1)
    {
        char *buf = malloc(size + 1);
        int ret = read(fd, buf, size);
        buf[ret > 0 ? ret : 0] = 0;
        close(fd);
        return buf;
    }

    return NULL;
}

static char patch_path[PATH_MAX];
static time_t mtime;
static int engine;
static pid_t g_pid = -1;
static int g_pending_changes;
static patch_state_t g_pending_state;
static volatile sig_atomic_t g_stop;
static int g_lock_flag;

static void patch_lock(void)
{
    while (__sync_lock_test_and_set(&g_lock_flag, 1))
    {
        usleep(2000);
    }
}

static void patch_unlock(void)
{
    __sync_lock_release(&g_lock_flag);
}

static int apply_current(pid_t pid)
{
    int ret;

    get_debug_level();
    if (get_engine() == ENGINE_PTRACE)
    {
        if (pt_attach(pid))
        {
            printf("[WARNING] pt_attach failed\n");
            return -1;
        }
        ret = apply_patches(pid);
        pt_detach(pid, 0);
        return ret;
    }

    return apply_patches(pid);
}

/* Consume and apply a queued web UI state. patch_lock must be held. */
static int apply_pending(pid_t pid)
{
    struct stat st;

    if (!g_pending_changes)
    {
        return 0;
    }

    g_pending_changes = 0;
    if (update_patch_state(&g_pending_state))
    {
        return -1;
    }

    apply_current(pid);
    if (stat(patch_path, &st) == 0)
    {
        mtime = st.st_mtime;
    }
    return 1;
}

static void reload_and_apply(pid_t pid)
{
    struct stat st;

    patch_lock();
    if (g_pending_changes)
    {
        apply_pending(pid);
    }
    else if (stat(patch_path, &st) == 0 && st.st_size > 0 &&
             mtime != st.st_mtime)
    {
        char* buf = read_txt_file(patch_path, st.st_size);
        if (buf && load_json_patch(buf))
        {
            get_debug_level();
            apply_current(pid);
        }
        mtime = st.st_mtime;
    }
    patch_unlock();
}

static void process_patch(pid_t pid, int delay)
{
    patch_lock();
    g_pid = pid;
    patch_unlock();

    int kq = kqueue();
    if (kq == -1)
    {
        perror("kqueue");
        return;
    }

    struct kevent kev;
    EV_SET(&kev, pid, EVFILT_PROC, EV_ADD | EV_ENABLE | EV_CLEAR, NOTE_EXIT, 0, NULL);

    int ret = kevent(kq, &kev, 1, NULL, 0, NULL);
    if (ret == -1)
    {
        printf("[WARNING] kevent registration failed for pid %d: %s\n", pid, strerror(errno));
        close(kq);
        if (!g_stop)
        {
            sleep(3);
        }
        return;
    }

    printf("[INFO] Waiting for pid %d to exit...\n", pid);

    int counter = 0;
    if (delay <= 0)
    {
        counter = -1;
    }

    while (!g_stop)
    {
        struct kevent event;
        struct timespec tout = {1, 0};
        int nev = kevent(kq, NULL, 0, &event, 1, &tout);

        if (nev < 0)
        {
            printf("[WARNING] kevent wait failed: %s\n", strerror(errno));
            break;
        }

        if (nev > 0 && event.fflags & NOTE_EXIT)
        {
            printf("[INFO] Process %d exited\n", pid);
            break;
        }

        if (nev == 0)
        {
            if (counter >= 0 && ++counter == delay)
            {
                patch_lock();
                if (!g_pending_changes)
                {
                    apply_current(pid);
                }
                else
                {
                    apply_pending(pid);
                }
                patch_unlock();
                counter = -1;
            }
            else if (counter == -1)
            {
                reload_and_apply(pid);
            }
        }
    }

    close(kq);
}

static void finish_game(void)
{
    patch_lock();
    g_pid = -1;
    g_pending_changes = 0;
    free_json_patch();
    patch_unlock();
}

static void load_and_patch(pid_t child_pid, const char *title_id)
{
    // Check if patch exists
    snprintf(patch_path, sizeof(patch_path), "/data/pspatcher/%s.json", title_id);
    struct stat st;
    if (stat(patch_path, &st) != 0 || st.st_size <= 0)
    {
        return;
    }

    int delay = 0;
    int loaded = 0;
    char* buf;

    patch_lock();
    buf = read_txt_file(patch_path, st.st_size);
    if (buf && load_json_patch(buf))
    {
        loaded = 1;
        delay = get_firstload_delay();
        get_debug_level();
    }
    if (!loaded || strcmp(title_id, get_app_id()))
    {
        free_json_patch();
        patch_unlock();
        return;
    }

    mtime = st.st_mtime;
    g_pid = child_pid;
    g_pending_changes = 0;
    patch_unlock();

    if (delay > 0)
    {
        notify("%s is running, auto patch in %ds...", title_id, delay);
    }

    process_patch(child_pid, delay);
    finish_game();
}

int pspatcher_main(void)
{
    pid_t syscore_pid = find_pid("SceSysCore.elf");
    if (syscore_pid == -1)
    {
        printf("[WARNING] Failed to find SceSysCore.elf pid\n");
        return -1;
    }

    int kq = kqueue();
    if (kq == -1)
    {
        perror("kqueue");
        return -1;
    }

    struct kevent kev;
    EV_SET(&kev, syscore_pid, EVFILT_PROC, EV_ADD | EV_ENABLE | EV_CLEAR,
           NOTE_FORK | NOTE_EXEC | NOTE_TRACK, 0, NULL);

    int ret = kevent(kq, &kev, 1, NULL, 0, NULL);
    if (ret == -1)
    {
        perror("kevent");
        close(kq);
        return -1;
    }

    notify("websrv pspatcher plugin v" APP_VERSION " By SunnyQeen");
    printf("[INFO] Monitoring SceSysCore.elf (pid %d) for app launches...\n", syscore_pid);

    pid_t child_pid = -1;

    while (!g_stop)
    {
        struct kevent event;
        struct timespec tout = {1, 0};
        int nev = kevent(kq, NULL, 0, &event, 1, &tout);

        if (g_stop)
        {
            break;
        }

        if (nev < 0)
        {
            perror("kevent");
            continue;
        }

        if (nev == 0)
            continue;

        if (event.fflags & NOTE_CHILD)
        {
            child_pid = event.ident;
        }

        if (event.fflags & NOTE_EXEC && child_pid != -1 && event.ident == child_pid)
        {
            app_info_t appinfo = {0};
            if (sceKernelGetAppInfo(child_pid, &appinfo) != 0)
            {
                child_pid = -1;
                continue;
            }

            char title_id[10] = {0};
            memcpy(title_id, appinfo.title_id, 9);

            load_and_patch(child_pid, title_id);
            child_pid = -1;
        }
    }

    close(kq);
    return 0;
}

void pspatcher_request_stop(void)
{
    g_stop = 1;
}

int read_patches(patch_state_t *out)
{
    if (!out)
    {
        return -1;
    }

    patch_lock();
    if (read_patch_state(out))
    {
        memset(out, 0, sizeof(*out));
    }
    else if (g_pending_changes && out->count == g_pending_state.count)
    {
        int i;

        for (i = 0; i < out->count; i++)
        {
            out->sets[i].enable = g_pending_state.sets[i].enable;
        }
    }
    out->running = g_pid > 0;
    patch_unlock();
    return 0;
}

int apply_patch_state(const patch_state_t *in)
{
    patch_state_t cur;
    int i;

    if (!in)
    {
        return -1;
    }

    patch_lock();
    if (g_pid <= 0 || read_patch_state(&cur) || cur.count != in->count)
    {
        patch_unlock();
        return -1;
    }

    if (cur.count == 0)
    {
        patch_unlock();
        return 0;
    }

    for (i = 0; i < cur.count; i++)
    {
        cur.sets[i].enable = in->sets[i].enable ? 1 : 0;
    }

    g_pending_state = cur;
    g_pending_changes = 1;
    patch_unlock();
    return 0;
}

int save_patches(const patch_state_t *in)
{
    patch_state_t cur;
    int i;

    if (!in)
    {
        return -1;
    }

    patch_lock();
    if (g_pid <= 0 || read_patch_state(&cur) || cur.count != in->count)
    {
        patch_unlock();
        return -1;
    }

    for (i = 0; i < cur.count; i++)
    {
        cur.sets[i].enable = in->sets[i].enable ? 1 : 0;
    }

    if (update_patch_file(&cur, patch_path))
    {
        patch_unlock();
        return -1;
    }

    patch_unlock();
    return 0;
}

int get_target_module_address(pid_t pid, const char *mname, size_t *maddr)
{
    uint32_t handle;
    if (!kernel_dynlib_handle(pid, mname, &handle))
    {
        *maddr = kernel_dynlib_mapbase_addr(pid, handle);
        return *maddr ? 0 : -1;
    }
    return -1;
}

#define ROUND_PG(x) (((x) + (PAGE_SIZE - 1)) & ~(PAGE_SIZE - 1))
#define TRUNC_PG(x) ((x) & ~(PAGE_SIZE - 1))

int map_target_process_memory(pid_t pid, size_t maddr, size_t offset, size_t size)
{
    if (engine == ENGINE_PTRACE)
    {
        size_t offset_a = TRUNC_PG(offset);
        size_t size_a = ROUND_PG(offset - offset_a + size);

        size_t addr = pt_mmap(pid, maddr + offset_a, size_a, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (addr == -1ull)
        {
            return -1;
        }
        else if (addr != maddr + offset_a)
        {
            pt_munmap(pid, addr, size_a);
        }

        return 0;
    }

    return -1;
}

int read_target_process_memory(pid_t pid, size_t maddr, size_t offset, uint8_t *buf, size_t size)
{
    if (engine == ENGINE_PTRACE)
    {
        size_t offset_a = TRUNC_PG(offset);
        size_t size_a = ROUND_PG(offset - offset_a + size);

        if(kernel_mprotect(pid, maddr + offset_a, size_a, PROT_READ | PROT_WRITE | PROT_EXEC))
        {
            printf("[WARNING] kernel_mprotect failed\n");
            return -1;
        }

        return pt_copyout(pid, maddr + offset, buf, size);
    }

    return mdbg_io_copyout(pid, maddr + offset, buf, size);
}

int write_target_process_memory(pid_t pid, size_t maddr, size_t offset, const uint8_t *buf, size_t size)
{
    if (engine == ENGINE_PTRACE)
    {
        return pt_copyin(pid, buf, maddr + offset, size);
    }

    return mdbg_io_copyin(pid, buf, maddr + offset, size);
}
