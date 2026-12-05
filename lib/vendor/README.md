# Vendored libraries

Copied in so the project builds on a fresh VM with no extra installs. Headers keep
the install layout, so code includes `<string8/string8.h>`, `<alloc/alloc.h>` and
`<logger/logger.h>` exactly as with a system install.

| Lib     | Source                                                             | Commit   | Kind        |
|---------|--------------------------------------------------------------------|----------|-------------|
| string8 | [UShouldRun/CString8](https://github.com/UShouldRun/CString8)       | d89c351+ | .c + header |
| alloc   | [UShouldRun/Arena-Allocator](https://github.com/UShouldRun/Arena-Allocator) | af99221  | .c + header |
| vector  | [UShouldRun/CVector](https://github.com/UShouldRun/CVector)         | a8c56eb  | header only |
| pair    | [UShouldRun/CPair](https://github.com/UShouldRun/CPair)             | afbdb07  | header only |
| logger  | [UShouldRun/OdenJournal](https://github.com/UShouldRun/OdenJournal) | 154adac  | .c + header |

`+` = copied with changes not yet pushed upstream.

`make install-libs` clones these repos, installs them into `/usr/local` and deletes
this directory; the build then links the system copies (`-llogger -lstring8 -lalloc`).
It installs what GitHub has.

## Local patches

- **string8:** whitespace-only header change.

alloc v2.1.5 fixes `arena_realloc`/`pool_realloc` for pointers outside the first
node and recycles the pool's free-region descriptors (a long alloc/free run
used to exhaust them). OdenJournal v1.0.1 builds under `-Wpedantic`, at `-O0`
and as C23.
