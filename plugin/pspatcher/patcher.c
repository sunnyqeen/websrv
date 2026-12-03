#include "tiny-json.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include "patcher.h"

#define JSON_MAX 4096
#define if_notify(x, fmt, ...) do {if(x) notify(fmt, __VA_ARGS__);} while(0)

void notify(const char* fmt, ...);

static json_t _jmem[JSON_MAX];
static char* _jbuf = NULL;
static const json_t* _json = NULL;
static int _debug = 0;

const void* load_json_patch(char* buf)
{
    free_json_patch();

    _json = json_create(buf, _jmem, JSON_MAX);
    if (!_json)
    {
        free(buf);
        buf = NULL;
    }

    _jbuf = buf;
    return _json;
}

void free_json_patch()
{
    _json = NULL;
    if (_jbuf)
    {
        free(_jbuf);
        _jbuf = NULL;
    }
}

const char* get_app_id()
{
    const json_t* json = json_getProperty(_json, "id");
    if (json && json_getType(json) == JSON_TEXT)
    {
        return json_getValue(json);
    }

    return "";
}

const char* get_name()
{
    const json_t* json = json_getProperty(_json, "name");
    if (json && json_getType(json) == JSON_TEXT)
    {
        return json_getValue(json);
    }

    return get_app_id();
}

const char* get_app_version()
{
    const json_t* json = json_getProperty(_json, "version");
    if (json && json_getType(json) == JSON_TEXT)
    {
        return json_getValue(json);
    }

    return "";
}

int get_firstload_delay()
{
    const json_t* json = json_getProperty(_json, "delay");
    if (json && json_getType(json) == JSON_INTEGER)
    {
        return json_getInteger(json);
    }

    return 0;
}

int get_engine()
{
    const json_t* json = json_getProperty(_json, "engine");
    if (json && json_getType(json) == JSON_INTEGER)
    {
        return json_getInteger(json);
    }

    return 0;
}

int get_debug_level()
{
    const json_t* json = json_getProperty(_json, "debug");
    if (json && json_getType(json) == JSON_INTEGER)
    {
        _debug = json_getInteger(json);
    }

    return _debug;
}

static int mem_match(const char* str, size_t size, const uint8_t* target)
{
    char buf[3];
    int ret = 0;
    for (size_t i = 0; i < size / 2; i++)
    {
        buf[0] = str[i * 2];
        buf[1] = str[i * 2 + 1];
        buf[2] = 0;

        if (buf[0] =='?' || buf[1] == '?')
        {
            ret = 0;
        }
        else
        {
            int val = (int)strtol(buf, NULL, 16);
            ret = val - target[i];
        }

        if (ret != 0)
        {
            break;
        }
    }

    return ret;
}

static void mem_patch(const char* str, size_t size, uint8_t* target)
{
    char buf[3];
    for (size_t i = 0; i < size / 2; i++)
    {
        buf[0] = str[i * 2];
        buf[1] = str[i * 2 + 1];
        buf[2] = 0;

        if (buf[0] !='?' && buf[1] != '?')
        {
            uint8_t val = (uint8_t)strtol(buf, NULL, 16);
            target[i] = val;
        }
    }
}

static int do_memmap(pid_t pid, size_t maddr, const char* offset, const char* size)
{
    size_t soffset = strtoull(offset, NULL, 16);
    size_t ssize = strtoull(size, NULL, 16);

    int ret = map_target_process_memory(pid, maddr, soffset, ssize);
    if (ret)
    {
        if_notify(_debug, "%s: map memory with size %s failed\n", offset, size);
    }

    return ret;
}

static int apply_patch(pid_t pid, bool enable, size_t maddr, const char* offset, const char* data, const char* patch)
{
    size_t soffset = strtoull(offset, NULL, 16);
    size_t data_len = strlen(data);
    size_t patch_len = strlen(patch);

    if (data_len != patch_len || data_len % 2)
    {
        if_notify(_debug, "%s: patch data not correct\n", offset);
        return -1;
    }

    uint8_t* buf = malloc(data_len / 2);
    if (read_target_process_memory(pid, maddr, soffset, buf, data_len / 2))
    {
        free(buf);
        if_notify(_debug, "%s: read memory failed\n", offset);
        return -2;
    }

    int ret = 0;
    if (enable)
    {
        int no_match = mem_match(data, data_len, buf);
        if (no_match && !mem_match(patch, data_len, buf)) // not match org data but match patch data
        {
            if_notify(_debug, "%s: already patched\n", offset);
        }
        else if (!no_match) // match org data or not match patch data
        {
            mem_patch(patch, data_len, buf);
            if (!write_target_process_memory(pid, maddr, soffset, buf, data_len / 2))
            {
                if_notify(_debug, "%s: patch OK\n", offset);
            }
            else
            {
                if_notify(_debug, "%s: patch Failed\n", offset);
                ret = -3;
            }
        } 
        else
        {
            if_notify(_debug, "%s: not patched\n", offset);
            ret = -4;
        }
    }
    else
    {
        int no_match = mem_match(patch, data_len, buf);
        if (no_match && !mem_match(data, data_len, buf)) // not match patch data but match org data
        {
            if_notify(_debug, "%s: already restored\n", offset);
        }
        else if (!no_match) // match patch data or not match org data
        {
            mem_patch(data, data_len, buf);
            if (!write_target_process_memory(pid, maddr, soffset, buf, data_len / 2))
            {
                if_notify(_debug, "%s: restore OK\n", offset);
            }
            else
            {
                if_notify(_debug, "%s: restore Failed\n", offset);
                ret = -3;
            }
        }
        else
        {
            if_notify(_debug, "%s: not restored\n", offset);
            ret = -4;
        }
    }

    free(buf);
    return ret;
}

int apply_patches(pid_t pid)
{
    size_t module_addr = 0;
    const json_t* json = json_getProperty(_json, "module");
    if (!json || json_getType(json) != JSON_TEXT)
    {
        if_notify(_debug, "%s", "No module defined\n");
        return -1;
    }

    if (get_target_module_address(pid, json_getValue(json), &module_addr))
    {
        if_notify(_debug, "Can not get module %s address\n", json_getValue(json));
        return -1;
    }

    json = json_getProperty(_json, "patchsets");
    if (!json || json_getType(json) != JSON_ARRAY)
    {
        return -1;
    }

    int failed_count = 0;
    for (json = json_getChild(json); json; json = json_getSibling(json))
    {
        const json_t* j = json_getProperty(json, "enable");
        if (!j || json_getType(j) != JSON_BOOLEAN)
        {
            continue;
        }
        bool enable = json_getBoolean(j);

        j = json_getProperty(json, "name");
        const char* name = (j && json_getType(j) == JSON_TEXT) ? json_getValue(j) : "noname patch";

        j = json_getProperty(json, "memmaps");
        if (j && json_getType(j) == JSON_ARRAY)
        {
            for (j = json_getChild(j); j; j = json_getSibling(j))
            {
                const json_t* joffset = json_getProperty(j, "offset");
                const json_t* jsize = json_getProperty(j, "size");

                if (json_getType(joffset) == JSON_TEXT &&
                    json_getType(jsize) == JSON_TEXT)
                {
                    do_memmap(pid, module_addr, json_getValue(joffset), json_getValue(jsize));
                }
            }
        }

        j = json_getProperty(json, "patches");
        if (!j || json_getType(j) != JSON_ARRAY)
        {
            continue;
        }

        int ret = 0;
        for (j = json_getChild(j); j; j = json_getSibling(j))
        {
            const json_t* joffset = json_getProperty(j, "offset");
            const json_t* jdata = json_getProperty(j, "data");
            const json_t* jpatch = json_getProperty(j, "patch");

            if (json_getType(joffset) == JSON_TEXT &&
                json_getType(jdata) == JSON_TEXT &&
                json_getType(jpatch) == JSON_TEXT)
            {
                ret |= apply_patch(pid, enable, module_addr, json_getValue(joffset), json_getValue(jdata), json_getValue(jpatch));
            }
        }

        if (ret)
        {
            failed_count++;
            notify("Applying patch: %s [%s] failed\n", name, enable ? "Enable" : "Disable");
        }
        else
        {
            notify("Applying patch: %s [%s] OK\n", name, enable ? "Enable" : "Disable");
        }
    }

    return failed_count;
}

int read_patch_state(patch_state_t* out)
{
    const json_t* sets;
    const json_t* item;
    int n = 0;

    if (!out)
    {
        return -1;
    }

    memset(out, 0, sizeof(*out));
    if (!_json)
    {
        return -1;
    }

    snprintf(out->title_id, sizeof(out->title_id), "%s", get_app_id());
    snprintf(out->version, sizeof(out->version), "%s", get_app_version());

    sets = json_getProperty(_json, "patchsets");
    if (!sets || json_getType(sets) != JSON_ARRAY)
    {
        return 0;
    }

    for (item = json_getChild(sets); item; item = json_getSibling(item))
    {
        const json_t* field;
        const char* name;

        if (n >= PATCH_MAX_SETS)
        {
            return -1;
        }

        field = json_getProperty(item, "name");
        name = (field && json_getType(field) == JSON_TEXT) ? json_getValue(field) : "noname patch";
        snprintf(out->sets[n].name, sizeof(out->sets[n].name), "%s", name);

        field = json_getProperty(item, "enable");
        if (field && json_getType(field) == JSON_BOOLEAN)
        {
            out->sets[n].defined = 1;
            out->sets[n].enable = json_getBoolean(field) ? 1 : 0;
        }

        n++;
    }

    out->count = n;
    return 0;
}

typedef struct jbuf {
    char* data;
    size_t len;
    size_t cap;
} jbuf_t;

static int jb_add(jbuf_t* b, const char* s)
{
    size_t n;
    size_t cap;
    char* p;

    if (!s)
    {
        return 0;
    }

    n = strlen(s);
    if (b->len + n + 1 <= b->cap)
    {
        memcpy(b->data + b->len, s, n);
        b->len += n;
        b->data[b->len] = 0;
        return 0;
    }

    cap = b->cap ? b->cap : 1024;
    while (cap < b->len + n + 1)
    {
        if (cap > 8u * 1024u * 1024u)
        {
            return -1;
        }
        cap *= 2;
    }

    p = realloc(b->data, cap);
    if (!p)
    {
        return -1;
    }

    b->data = p;
    b->cap = cap;
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = 0;
    return 0;
}

static int jb_indent(jbuf_t* b, int depth)
{
    if (jb_add(b, "\n"))
    {
        return -1;
    }

    while (depth-- > 0)
    {
        if (jb_add(b, "  "))
        {
            return -1;
        }
    }

    return 0;
}

static int jb_quoted(jbuf_t* b, const char* s)
{
    static const char hex[] = "0123456789abcdef";

    if (jb_add(b, "\""))
    {
        return -1;
    }

    for (; s && *s; s++)
    {
        unsigned char c = (unsigned char)*s;
        char tmp[8];

        if (c == '\"' || c == '\\')
        {
            tmp[0] = '\\';
            tmp[1] = (char)c;
            tmp[2] = 0;
        }
        else if (c == '\n')
        {
            tmp[0] = '\\';
            tmp[1] = 'n';
            tmp[2] = 0;
        }
        else if (c == '\r')
        {
            tmp[0] = '\\';
            tmp[1] = 'r';
            tmp[2] = 0;
        }
        else if (c == '\t')
        {
            tmp[0] = '\\';
            tmp[1] = 't';
            tmp[2] = 0;
        }
        else if (c < 0x20)
        {
            tmp[0] = '\\';
            tmp[1] = 'u';
            tmp[2] = '0';
            tmp[3] = '0';
            tmp[4] = hex[c >> 4];
            tmp[5] = hex[c & 0xf];
            tmp[6] = 0;
        }
        else
        {
            tmp[0] = (char)c;
            tmp[1] = 0;
        }

        if (jb_add(b, tmp))
        {
            return -1;
        }
    }

    return jb_add(b, "\"");
}

static int emit_json(jbuf_t* b, const json_t* j, int depth, int is_patchset,
                     int index, const patch_state_t* st, int is_root);

static int emit_array(jbuf_t* b, const json_t* j, int depth, int as_sets,
                      const patch_state_t* st)
{
    const json_t* child;
    int first = 1;
    int index = 0;

    if (jb_add(b, "["))
    {
        return -1;
    }

    for (child = json_getChild(j); child; child = json_getSibling(child), index++)
    {
        if (!first && jb_add(b, ","))
        {
            return -1;
        }
        first = 0;
        if (jb_indent(b, depth + 1))
        {
            return -1;
        }
        if (emit_json(b, child, depth + 1, as_sets, index, st, 0))
        {
            return -1;
        }
    }

    if (!first && jb_indent(b, depth))
    {
        return -1;
    }

    return jb_add(b, "]");
}

static int emit_object(jbuf_t* b, const json_t* j, int depth, int is_patchset,
                       int index, const patch_state_t* st, int is_root)
{
    const json_t* child;
    int first = 1;
    int wrote_enable = 0;

    if (jb_add(b, "{"))
    {
        return -1;
    }

    for (child = json_getChild(j); child; child = json_getSibling(child))
    {
        const char* name = json_getName(child);

        if (!name)
        {
            continue;
        }

        if (!first && jb_add(b, ","))
        {
            return -1;
        }
        first = 0;
        if (jb_indent(b, depth + 1) || jb_quoted(b, name) || jb_add(b, ": "))
        {
            return -1;
        }

        if (is_patchset && !strcmp(name, "enable"))
        {
            int on = json_getType(child) == JSON_BOOLEAN && json_getBoolean(child);

            if (st && index >= 0 && index < st->count)
            {
                on = st->sets[index].enable ? 1 : 0;
            }
            if (jb_add(b, on ? "true" : "false"))
            {
                return -1;
            }
            wrote_enable = 1;
            continue;
        }

        if (is_root && !strcmp(name, "patchsets") && json_getType(child) == JSON_ARRAY)
        {
            if (emit_array(b, child, depth + 1, 1, st))
            {
                return -1;
            }
            continue;
        }

        if (emit_json(b, child, depth + 1, 0, -1, st, 0))
        {
            return -1;
        }
    }

    if (is_patchset && !wrote_enable && st && index >= 0 && index < st->count &&
        (st->sets[index].defined || st->sets[index].enable))
    {
        if (!first && jb_add(b, ","))
        {
            return -1;
        }
        if (jb_indent(b, depth + 1) || jb_add(b, "\"enable\": ") ||
            jb_add(b, st->sets[index].enable ? "true" : "false"))
        {
            return -1;
        }
        first = 0;
    }

    if (!first && jb_indent(b, depth))
    {
        return -1;
    }

    return jb_add(b, "}");
}

static int emit_json(jbuf_t* b, const json_t* j, int depth, int is_patchset,
                     int index, const patch_state_t* st, int is_root)
{
    if (!j)
    {
        return -1;
    }

    switch (json_getType(j))
    {
    case JSON_OBJ:
        return emit_object(b, j, depth, is_patchset, index, st, is_root);
    case JSON_ARRAY:
        return emit_array(b, j, depth, 0, st);
    case JSON_TEXT:
        return jb_quoted(b, json_getValue(j) ? json_getValue(j) : "");
    case JSON_BOOLEAN:
        return jb_add(b, json_getBoolean(j) ? "true" : "false");
    case JSON_INTEGER:
    case JSON_REAL:
        return jb_add(b, json_getValue(j) ? json_getValue(j) : "0");
    case JSON_NULL:
        return jb_add(b, "null");
    default:
        return -1;
    }
}

static int write_text_file(const char* path, const char* data, size_t len)
{
    char tmp[PATH_MAX];
    int fd;
    size_t off = 0;
    int n;

    n = snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    if (n < 0 || (size_t)n >= sizeof(tmp))
    {
        return -1;
    }

    fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0)
    {
        return -1;
    }

    while (off < len)
    {
        ssize_t wrote = write(fd, data + off, len - off);
        if (wrote < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            close(fd);
            unlink(tmp);
            return -1;
        }
        off += (size_t)wrote;
    }

    if (close(fd))
    {
        unlink(tmp);
        return -1;
    }

    if (rename(tmp, path))
    {
        unlink(tmp);
        return -1;
    }

    return 0;
}

static int build_patch_json(const patch_state_t* in, jbuf_t* buf)
{
    const json_t* sets;
    const json_t* item;
    int count = 0;

    if (!in || !buf || !_json)
    {
        return -1;
    }

    sets = json_getProperty(_json, "patchsets");
    if (sets && json_getType(sets) == JSON_ARRAY)
    {
        for (item = json_getChild(sets); item; item = json_getSibling(item))
        {
            count++;
        }
    }

    if (count != in->count)
    {
        return -1;
    }

    if (emit_json(buf, _json, 0, 0, -1, in, 1) || jb_add(buf, "\n"))
    {
        free(buf->data);
        memset(buf, 0, sizeof(*buf));
        return -1;
    }

    return 0;
}

int update_patch_state(const patch_state_t* in)
{
    jbuf_t buf;

    memset(&buf, 0, sizeof(buf));
    if (build_patch_json(in, &buf))
    {
        return -1;
    }

    return load_json_patch(buf.data) ? 0 : -1;
}

int update_patch_file(const patch_state_t* in, const char* path)
{
    jbuf_t buf;

    memset(&buf, 0, sizeof(buf));
    if (!path || build_patch_json(in, &buf))
    {
        return -1;
    }

    if (write_text_file(path, buf.data, buf.len))
    {
        free(buf.data);
        return -1;
    }

    if (!load_json_patch(buf.data))
    {
        return -1;
    }

    return 0;
}