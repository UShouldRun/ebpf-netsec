#ifndef __JOURNAL_H__
#define __JOURNAL_H__

#include <stdio.h>
#include <stdbool.h>

#include <alloc/alloc.h>
#include <string8/string8.h>
#include <logger/logger.h> /* OdenJournal: lib/vendor, or installed by make install-libs */

#include "utils.h"

/**
 * @file journal.h
 * @brief The controller's log: one process-wide OdenJournal logger
 *
 * * The logger is named `logger`, so OdenJournal's *_emit / *_emitf macros work in every module.
 *
 * * Frames: one frame is always open. journal_flush ends it, writes its messages to stderr
 * (one line each) and opens the next. Emit, then flush at the end of each step.
 * - A frame is built into one arena allocation when it is flushed, so it must fit in half of
 * JOURNAL_NODE: flush after each step or event, never once after a loop over rules or events.
 *
 * * Memory: OdenJournal frees only on logger_destroy. A flush that finds half the arena's first
 * node used recreates the logger, so a long run (drop log under a flood) stays at one node.
 *
 * * libbpf output (including the verifier log of a failed load) goes through the journal:
 * warnings always, info/debug only when verbose.
 *
 * * Verbose shows the debug levels too, with each message's call site.
 */

#define JOURNAL_NODE    KB(256) /* arena node: a frame must fit in half of it */
#define JOURNAL_NODES   16      /* nodes before an allocation fails */
#define JOURNAL_MSG_MAX KB(32)  /* longer libbpf messages keep only their tail */

extern Logger logger;

bool journal_init  (const bool verbose);
void journal_flush (void);
bool journal_free  (void);

#endif // !__JOURNAL_H__
