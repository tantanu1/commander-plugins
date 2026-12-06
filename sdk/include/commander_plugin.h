/* Commander plugin C ABI, version 1. Guide: docs/PLUGIN-DEV.md.
 * Mirrored in Rust by plugins/abi (crate commander_plugin_abi, layout asserted at compile time).
 *
 * Rules:
 * - Export one symbol: cmdr_plugin_entry. Return NULL to refuse the host ABI.
 * - Every struct starts with `uint32_t size` (= sizeof as compiled). Fields are only ever
 *   appended; the host treats fields past `size` as NULL. A NULL fn = unsupported.
 * - Strings: cmdr_str {ptr,len}, UTF-8, NOT NUL-terminated.
 * - Paths inside a vfs: '/'-separated, relative to the mount root, "" = root, no "..".
 * - Host -> plugin inputs are borrowed for the call only. Plugin -> host outputs (entry names,
 *   last_error text) stay valid until the next call on the same handle (or thread for
 *   last_error); the host copies them at once.
 * - Handles (fs, iterator, reader, writer) are opaque `void*`. A `const cmdr_job*` passed to an
 *   *_begin/*_open fn stays valid until the matching end/close/finish/abort.
 * - Threading: calls never come from the UI thread. threading = "serial" (manifest default):
 *   the host serializes every call into the plugin. threading = "concurrent": fns taking an fs
 *   handle MUST be thread-safe (the host caches one fs handle per mount and shares it across
 *   listing, copy and viewer threads); one iterator/reader/writer is never used by two threads
 *   at once, but may move between threads between calls.
 * - Versioning: CMDR_ABI bumps only on breaking changes. Appending fields/fns (covered by
 *   `size`) is not breaking and does not bump it.
 * - Never let a C++ exception / Rust panic unwind out of these fns.
 */
#ifndef COMMANDER_PLUGIN_H
#define COMMANDER_PLUGIN_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32)
#define CMDR_EXPORT __declspec(dllexport)
#else
#define CMDR_EXPORT __attribute__((visibility("default")))
#endif

#define CMDR_ABI 1u

/* Status codes (int32_t). Unknown values are treated as CMDR_INTERNAL. */
#define CMDR_OK 0
#define CMDR_NOT_FOUND 1
#define CMDR_DENIED 2
#define CMDR_EXISTS 3
#define CMDR_IO 4
#define CMDR_CANCELLED 5
#define CMDR_UNSUPPORTED 6
#define CMDR_INVALID 7
#define CMDR_INTERNAL 8
#define CMDR_AUTH 9      /* credentials missing/rejected */
#define CMDR_NOT_EMPTY 10 /* remove_dir on a non-empty dir */
#define CMDR_AUTH_EXPIRED 11 /* credentials expired / need a login (hosts before it: INTERNAL).
                              * last_error: line 1 = message for the user, then optional lines
                              * "login=<argv, tab-separated>" (the host runs it without a shell,
                              * detached, when the user presses "Log in"; only allow-listed
                              * programs, currently "aws") and "install=<hint>"
                              * (shown when argv[0] is not on PATH). Never a secret. */
#define CMDR_NEED_PASSPHRASE 12 /* a key file needs its passphrase (hosts before it: INTERNAL).
                                 * last_error: line 1 = message, then "key=<key file path>" and
                                 * "wrong=1" when the last passphrase was refused; "password=1":
                                 * an account password for "key=user@host" instead. The host asks
                                 * the user and reopens with open(mount + "\n" + passphrase).
                                 * Never the passphrase itself. */
#define CMDR_UNKNOWN_HOST_KEY 13 /* the server host key is not trusted yet (first connect;
                                  * hosts before it: INTERNAL). last_error: line 1 = message,
                                  * then "host=", "type=", "fp=SHA256:...". The host asks the
                                  * user; yes = open(mount + "\n" + "\x01trust-host-key=" + fp),
                                  * the plugin records the key. A CHANGED key is AUTH, never this. */

/* cmdr_entry.kind */
#define CMDR_FILE 0u
#define CMDR_DIR 1u
#define CMDR_SYMLINK 2u

/* cmdr_entry.attrs bits */
#define CMDR_ATTR_LINK 1u /* the entry is a link (kind = what it points at): the host browses
                           * into a linked dir, but delete removes only the link and
                           * copy/move never recurse through it */
/* attrs bits 8..15: icon hint; 0 or an unknown value = the usual folder / file icon.
 * ACCOUNT / BUCKET: dirs only. VM..DISK (Commander 0.0.55+): dirs and files. */
#define CMDR_ATTR_ICON_SHIFT 8u
#define CMDR_ATTR_ICON_MASK (0xffu << CMDR_ATTR_ICON_SHIFT)
#define CMDR_ICON_ACCOUNT 1u /* a login / profile / connection */
#define CMDR_ICON_BUCKET 2u  /* a bucket / container */
#define CMDR_ICON_VM 3u        /* a virtual machine */
#define CMDR_ICON_CONTAINER 4u /* a container (LXC, docker, ...) */
#define CMDR_ICON_SERVER 5u    /* a node / host */
#define CMDR_ICON_STORAGE 6u   /* a storage / datastore */
#define CMDR_ICON_DISK 7u      /* a disk image / volume */

/* write_open flags */
#define CMDR_WRITE_OVERWRITE 1u /* replace an existing file; without it: CMDR_EXISTS */

typedef struct cmdr_str {
    const uint8_t* ptr;
    size_t len;
} cmdr_str;

/* Extensible: list_next/stat get the host's `entry_size` (= array stride). The plugin writes
 * min(sizeof(cmdr_entry), entry_size) bytes per entry and sets `size` to that count. The host
 * needs at least every field before `attrs`; fields past `size` read as defaults. */
typedef struct cmdr_entry {
    uint32_t size;      /* bytes of this entry filled by the plugin */
    uint32_t kind;      /* CMDR_FILE / CMDR_DIR / CMDR_SYMLINK */
    cmdr_str name;      /* plain name: no '/', '\\', ':', NUL, not "." / ".." (stat: ignored) */
    uint64_t file_size; /* bytes, 0 for dirs */
    int64_t mtime_ns;   /* unix ns; INT64_MIN = unknown */
    uint32_t attrs;     /* os-ish bits, 0 = none */
    uint32_t reserved;  /* 0 */
    /* append-only below (Commander 0.0.55+; older hosts pass a smaller entry_size) */
    /* Plugin columns: TAB-separated RAW values in plugin.toml [[vfs.columns]] order, "" = none:
     * text as is; bytes = integer; percent = decimal 0..100; duration = seconds; ratio_bytes =
     * "used/total" (integers). The host formats and sorts them. list_next only (stat: ignored);
     * valid like `name`. */
    cmdr_str cols;
} cmdr_entry;

/* Long-call context (may be NULL). `cancel` points at a byte the host sets to nonzero when the
 * user cancels: poll it between network round trips and return CMDR_CANCELLED. */
typedef struct cmdr_job {
    uint32_t size;
    const volatile uint8_t* cancel; /* may be NULL */
    void* ctx;
    void (*progress)(void* ctx, uint64_t done, uint64_t total); /* may be NULL */
} cmdr_job;

#define CMDR_LOG_ERROR 0
#define CMDR_LOG_WARN 1
#define CMDR_LOG_INFO 2
#define CMDR_LOG_DEBUG 3

/* Host services, valid for the plugin's whole lifetime. */
typedef struct cmdr_host {
    uint32_t size;
    uint32_t abi;
    void* ctx;
    void (*log)(void* ctx, int32_t level, cmdr_str msg);
    /* Commander 0.0.37+: CMDR_HOST_* bits. Older hosts end at `log`: read `flags` only if
     * size >= offsetof(cmdr_host, flags) + sizeof(uint64_t), else treat it as 0. */
    uint64_t flags;
} cmdr_host;

/* Settings: no ABI call. plugin.toml `[settings]` (docs/PLUGINS.md "Plugin settings", host
 * 0.0.39+) makes Options > Plugins edit the plugin's own TOML file next to config.toml; read
 * it yourself, ideally when a job starts, so edits apply without a restart. */

/* Host honours plugin.toml `[vfs] remove_is_action`. A plugin whose remove_file is an action
 * (kill, uninstall, delete a tree) must return NULL from cmdr_plugin_entry without it. */
#define CMDR_HOST_REMOVE_IS_ACTION 1u

typedef struct cmdr_vfs {
    uint32_t size;
    /* Required. config = mount string, e.g. "s3://bucket" (scheme://authority). */
    int32_t (*open)(cmdr_str config, void** fs_out);
    void (*close)(void* fs);
    /* Required. Detail of the last failed call on the calling thread ("" if none). */
    cmdr_str (*last_error)(void);
    /* Required. Batch listing: list_next fills up to `cap` entries, *n == 0 = done. */
    int32_t (*list_begin)(void* fs, cmdr_str dir, const cmdr_job* job, void** it_out);
    int32_t (*list_next)(void* it, cmdr_entry* buf, size_t entry_size, size_t cap, size_t* n);
    void (*list_end)(void* it);
    /* Required. CMDR_NOT_FOUND if absent. path "" = root (a dir). */
    int32_t (*stat)(void* fs, cmdr_str path, const cmdr_job* job, cmdr_entry* out,
                    size_t entry_size);
    /* Read stream from byte `offset`; read sets *n = 0 at EOF. */
    int32_t (*read_open)(void* fs, cmdr_str path, uint64_t offset, const cmdr_job* job, void** rd_out);
    int32_t (*read)(void* rd, uint8_t* buf, size_t cap, size_t* n);
    void (*read_close)(void* rd);
    /* Write stream. Parent dir must exist. Nothing is visible at `path` before write_finish
     * returns CMDR_OK; write_finish and write_abort both free `wr`. size_hint: total bytes
     * or UINT64_MAX if unknown. */
    int32_t (*write_open)(void* fs, cmdr_str path, uint32_t flags, uint64_t size_hint,
                          const cmdr_job* job, void** wr_out);
    int32_t (*write)(void* wr, const uint8_t* buf, size_t len);
    int32_t (*write_finish)(void* wr);
    void (*write_abort)(void* wr);
    int32_t (*mkdir)(void* fs, cmdr_str path, const cmdr_job* job); /* CMDR_EXISTS if present */
    /* If remove_file is an action, not a delete (kill a process, run an uninstaller), say so in
     * plugin.toml `[vfs] remove_is_action = true` (host v0.0.37+; older hosts ignore it): the
     * host then never moves files out of the plugin and refuses F8 on a folder. */
    int32_t (*remove_file)(void* fs, cmdr_str path, const cmdr_job* job);
    int32_t (*remove_dir)(void* fs, cmdr_str path, const cmdr_job* job); /* empty dirs only */
    /* Rename/move within this fs (file or dir). CMDR_EXISTS if `to` exists: never replaces. */
    int32_t (*rename)(void* fs, cmdr_str from, cmdr_str to, const cmdr_job* job);
    /* append-only below this line */
    /* Optional (Commander >= 0.0.10; older hosts never call it, older plugins leave it out of
     * `size` = NULL). Public text form of `path` in this mount, used when the host copies a path
     * out as text (copy names / path to the clipboard), e.g. s3 maps mount "s3://<profile>" +
     * "bucket/key" to "s3://bucket/key". Pure: no I/O, no blocking. Called on ANY thread (also
     * the UI thread) and WITHOUT the "serial" lock, so it must be thread-safe. CMDR_OK: *out =
     * UTF-8 text (no control chars) valid until the next call on this thread. Any other status
     * (or NULL): the host copies its own path. */
    int32_t (*public_url)(void* fs, cmdr_str path, cmdr_str* out);
    /* Optional (Commander >= 0.0.48; NULL / CMDR_UNSUPPORTED = the host walks the dir with
     * list_begin itself). Files and bytes under dir `path` ("" = root), recursive, links not
     * followed: for stores that can sum a subtree in one go (s3: one ListObjectsV2 without a
     * delimiter). Worker thread, serial lock as usual; poll job->cancel (CMDR_CANCELLED) and
     * call job->progress(done bytes, 0) now and then if you like. */
    int32_t (*dir_size)(void* fs, cmdr_str path, const cmdr_job* job, uint64_t* files,
                        uint64_t* bytes);
    /* Optional (Commander >= 0.0.48; NULL / CMDR_UNSUPPORTED = the host shows its own name,
     * size and date). Properties dialog (Alt+Enter, right click > Properties) of `path`: *out =
     * UTF-8 lines "name\tvalue\n" in display order (no other control chars; the host drops bad
     * lines), valid until the next call on this thread. Worker thread, may do I/O. */
    int32_t (*properties)(void* fs, cmdr_str path, const cmdr_job* job, cmdr_str* out);
} cmdr_vfs;

/* Plugin actions (Commander 0.0.55+; older hosts never call them): the host's right-click menu on
 * an entry of this plugin. Both run on a worker thread, serial lock as usual.
 * list: *out = UTF-8 lines "id\tlabel[\tflag...]\n" for `path`, in menu order, valid until the
 *   next call on this thread; "" = none. Flags: "confirm" (the host asks Yes/No first),
 *   "prompt=<field>[,<field>...]" (the host asks for those values first; a field named
 *   "password" or ending in "password" is masked), "sep" (a separator line before it). ids and
 *   labels: no TAB / control chars. Only actions valid now (e.g. for the item's state).
 * run: run action `id` on `path`; args = the prompt values TAB-separated in field order ("" if
 *   none; secrets: never log them). Poll job->cancel. The host rereads the panel after CMDR_OK. */
typedef struct cmdr_commands {
    uint32_t size;
    int32_t (*list)(void* fs, cmdr_str path, cmdr_str* out);
    int32_t (*run)(void* fs, cmdr_str path, cmdr_str id, cmdr_str args, const cmdr_job* job);
} cmdr_commands;

/* Document viewer (Commander 0.0.56+; plugin.toml kinds = ["viewer"], [viewer] extensions).
 * The host opens a local file and draws its pages in the Lister (F3) and quick view (Ctrl+Q).
 * One document handle is used by one thread at a time (any thread); different documents may
 * be used at once from different threads. All fns required.
 * open: `path` = a local file; *pages_out = page count (>= 1).
 * page_size: page `page` (0-based) in points (1/72 in), rotation applied.
 * render: page `page` scaled to `w` x `h` pixels, RGBA8 straight alpha, rows of w*4 bytes, into
 *   `buf` (`cap` >= w*h*4). Poll job->cancel; return CMDR_CANCELLED when set. */
typedef struct cmdr_viewer {
    uint32_t size;
    int32_t (*open)(cmdr_str path, void** doc_out, uint32_t* pages_out);
    void (*close)(void* doc);
    cmdr_str (*last_error)(void);
    int32_t (*page_size)(void* doc, uint32_t page, float* w, float* h);
    int32_t (*render)(void* doc, uint32_t page, uint32_t w, uint32_t h, uint8_t* buf, size_t cap,
                      const cmdr_job* job);
} cmdr_viewer;

typedef struct cmdr_plugin {
    uint32_t size;
    uint32_t abi; /* must equal CMDR_ABI */
    const cmdr_vfs* vfs; /* NULL = kind absent */
    const cmdr_viewer* viewer; /* NULL = kind absent (Commander 0.0.56+) */
    const void* columns;  /* reserved, NULL (columns: plugin.toml [[vfs.columns]] + entry.cols) */
    const cmdr_commands* commands; /* NULL = no actions (Commander 0.0.55+) */
} cmdr_plugin;

/* `host` stays valid until the library is unloaded. */
CMDR_EXPORT const cmdr_plugin* cmdr_plugin_entry(uint32_t host_abi, const cmdr_host* host);

#ifdef __cplusplus
}
#endif
#endif /* COMMANDER_PLUGIN_H */
