#include "journal_private.h"

Logger logger = {0}; /* LOGGER_NULL is a compound literal: not a constant initializer */

static u32 journal_mask = LOG_ALL;

// ================# PRIVATE HELPERS #================

static Logger __journal_create(void) {
  Logger created = logger_create(JOURNAL_NODE, JOURNAL_NODES);
  if (created.arena == NULL)
    return LOGGER_NULL;

  /* A new logger has no frame of its own to emit into yet. */
  if (logger_frame_begin(&created) != 0) {
    logger_destroy(created);
    return LOGGER_NULL;
  }

  return created;
}

/* libbpf messages end in '\n'; the journal adds its own. */
static inline u64 __journal_trim(const str8 msg) {
  u64 s_str = msg.s_str;
  while (s_str > 0 && msg.str[s_str - 1] == '\n')
    s_str--;

  return s_str;
}

// ================# PUBLIC #================

bool journal_init(const bool verbose) {
  journal_mask = verbose ? LOG_DEBUG : LOG_ALL;

  logger = __journal_create();
  if (logger.arena == NULL)
    return false;

  libbpf_set_print(__journal_libbpf_print);

  return true;
}

void journal_flush(void) {
  if (logger.arena == NULL)
    return;

  const str8 out = logger_frame_end(&logger, journal_mask);
  if (out.str != NULL) {
    fprintf(stderr, "%.*s\n", STR8_FMT(out));
    fflush(stderr);
  }

  /* Popped frames are not reclaimed: swap in a fresh logger once half the first node is
   * used, before the next frame could spill into a second one. If the swap fails, keep
   * the old logger and grow. */
  if (arena_get_size_used(logger.arena) > JOURNAL_NODE / 2 || arena_get_size_nodes(logger.arena) > 1) {
    const Logger fresh = __journal_create();
    if (fresh.arena != NULL) {
      logger_destroy(logger);
      logger = fresh;
      return;
    }
  }

  logger_frame_begin(&logger);
}

bool journal_free(void) {
  journal_flush();
  libbpf_set_print(NULL);

  const bool destroyed = logger_destroy(logger);
  logger = LOGGER_NULL;

  return destroyed;
}

// ================# PRIVATE #================

i32 __journal_libbpf_print(enum libbpf_print_level level, const char* fmt, va_list args) {
  if (level != LIBBPF_WARN && journal_mask != LOG_DEBUG)
    return 0;

  va_list args_copy;
  va_copy(args_copy, args);
  const i32 s_msg = vsnprintf(NULL, 0, fmt, args_copy);
  va_end(args_copy);
  if (s_msg <= 0)
    return 0;

  const LogLevel log_level = level == LIBBPF_WARN ? LOG_WARN : LOG_DEBUG_INFO;

  /* Usual case: format straight into the journal's arena, where it lives until the flush. */
  if ((u64)s_msg <= JOURNAL_MSG_MAX) {
    str8 msg = string8_vformat_arena(logger.arena, fmt, args);
    if (msg.str == NULL)
      return 0;

    msg.s_str = __journal_trim(msg);
    logger_emit(logger, log_level, __LINE__, __func__, __FILE__, msg);
    journal_flush();

    return s_msg;
  }

  /* A verifier log can be megabytes: format it in a scratch arena of its own and keep
   * the tail, which holds the reason the load failed. */
  Arena* scratch = arena_create((u64)s_msg + KB(1), 1);
  if (scratch == NULL)
    return 0;

  const str8 msg = string8_vformat_arena(scratch, fmt, args);
  if (msg.str != NULL) {
    const u64
      s_str = __journal_trim(msg),
      cut   = s_str > JOURNAL_MSG_MAX ? s_str - JOURNAL_MSG_MAX : 0;

    logger_emitf(logger, log_level, __LINE__, __func__, __FILE__,
                 "libbpf: [%llu bytes cut]\n%.*s",
                 (unsigned long long)cut, (i32)(s_str - cut), (char*)msg.str + cut);
  }

  arena_destroy(scratch);
  journal_flush();

  return s_msg;
}
