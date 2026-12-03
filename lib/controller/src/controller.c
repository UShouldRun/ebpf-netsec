#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>

#include "controller_private.h"

// ================# PRIVATE HELPERS #================

static bool __str8_eq(const str8 str, const char* literal) {
  const u64 s_lit = strlen(literal);
  return str.s_str == s_lit && memcmp(str.str, literal, s_lit) == 0;
}

/* str8 is a slice, not a C string: copy before strtoull/inet_pton. */
static error8 __str8_u64(const str8 str, u64* out) {
  char buf[32];
  if (str.str == NULL || out == NULL || str.s_str == 0 || str.s_str >= sizeof(buf))
    return FW_ERR_RULE_SYNTAX;

  memcpy(buf, str.str, str.s_str);
  buf[str.s_str] = '\0';

  if (buf[0] == '-')
    return FW_ERR_RULE_SYNTAX; /* strtoull would wrap it to a huge u64 */

  errno = 0;
  char* end = NULL;
  const unsigned long long value = strtoull(buf, &end, 10);
  if (errno != 0 || end == buf || *end != '\0')
    return FW_ERR_RULE_SYNTAX;

  *out = (u64)value;
  return FW_OK;
}

static const char* __controller_reason(const u8 reason) {
  switch (reason) {
    case FW_REASON_CIDR: return "cidr";
    case FW_REASON_PORT: return "port";
    case FW_REASON_RATE: return "rate";
    default:             return "unknown";
  }
}

// ================# PUBLIC #================

error8 controller_init(Controller* ctl, Firewall* fw) {
  if (ctl == NULL || fw == NULL)
    return FW_ERR_NULL;

  memset(ctl, 0, sizeof(*ctl));
  ctl->fw      = fw;
  ctl->running = true;

  ctl->arena = arena_create(KB(64), 16);
  if (ctl->arena == NULL)
    return FW_ERR_NOMEM;

  ctl->events = ring_buffer__new(firewall_map_fd(fw, FW_MAP_EVENTS),
                                 __controller_on_event, ctl, NULL);
  if (ctl->events == NULL) {
    arena_destroy(ctl->arena);
    ctl->arena = NULL;
    return FW_ERR_RB_NEW;
  }

  return FW_OK;
}

error8 controller_load_rules(Controller* ctl, const str8 path) {
  if (ctl == NULL || path.str == NULL)
    return FW_ERR_NULL;
  if (ctl->arena == NULL)
    return FW_ERR_INVAL;

  char filename[PATH_MAX];
  if (path.s_str == 0 || path.s_str >= sizeof(filename))
    return FW_ERR_RULE_OPEN;

  memcpy(filename, path.str, path.s_str);
  filename[path.s_str] = '\0';

  FILE* file = fopen(filename, "rb");
  if (file == NULL)
    return FW_ERR_RULE_OPEN;

  if (fseek(file, 0, SEEK_END) != 0) {
    fclose(file);
    return FW_ERR_RULE_OPEN;
  }

  const long s_file = ftell(file);
  if (s_file < 0) {
    fclose(file);
    return FW_ERR_RULE_OPEN;
  }
  rewind(file);

  if (s_file == 0) {
    fclose(file);
    ctl->s_rules = 0;
    return FW_OK;
  }

  /* arena_alloc refuses a single allocation larger than the arena. */
  const u64 s_need = (u64)s_file + 1;
  if (arena_get_size(ctl->arena) < s_need) {
    arena_destroy(ctl->arena);
    ctl->arena = arena_create(s_need + KB(64), 16);
    if (ctl->arena == NULL) {
      fclose(file);
      return FW_ERR_NOMEM;
    }
  } else {
    arena_reset(ctl->arena);
  }

  u8* buf = arena_alloc(ctl->arena, s_need);
  if (buf == NULL) {
    fclose(file);
    return FW_ERR_NOMEM;
  }

  const u64 s_read = (u64)fread(buf, 1, (size_t)s_file, file);
  fclose(file);
  buf[s_read] = '\0';

  u32 rule_id = 0;
  u64 pos = 0;

  while (pos < s_read) {
    const u64 start_raw = pos;
    while (pos < s_read && buf[pos] != '\n')
      pos++;

    const u64 end_raw = pos;
    if (pos < s_read)
      pos++; /* skip the newline */

    /* '#' starts a comment, including after a rule. */
    u64 end = end_raw;
    for (u64 k = start_raw; k < end; k++) {
      if (buf[k] == '#') {
        end = k;
        break;
      }
    }

    /* Trim whitespace and a trailing CR so CRLF rule files work. */
    u64 start = start_raw;
    while (start < end && (buf[start] == ' ' || buf[start] == '\t' || buf[start] == '\r'))
      start++;
    while (end > start && (buf[end - 1] == ' ' || buf[end - 1] == '\t' || buf[end - 1] == '\r'))
      end--;

    const str8 line = string8_create(end - start, buf + start);
    if (line.s_str == 0 || line.str[0] == '#')
      continue;

    if (rule_id >= FW_MAX_RULES)
      return FW_ERR_RULE_TOO_MANY;

    const error8 err = __controller_parse_line(ctl, line, rule_id);
    if (err != FW_OK)
      return err;

    rule_id++;
  }

  ctl->s_rules = rule_id;
  return FW_OK;
}

error8 controller_dump_counters(Controller* ctl, FILE* file) {
  if (ctl == NULL || file == NULL)
    return FW_ERR_NULL;

  const i32 fd = firewall_map_fd(ctl->fw, FW_MAP_COUNTERS);
  if (fd < 0)
    return FW_ERR_INVAL;

  for (u32 rule_id = 0; rule_id < ctl->s_rules; rule_id++) {
    FwCounter counter = {0};
    const error8 err = maps_counter_sum(fd, rule_id, &counter);
    if (err != FW_OK)
      return err;

    fprintf(file, "rule %u: %llu packets, %llu bytes\n",
            rule_id,
            (unsigned long long)counter.packets,
            (unsigned long long)counter.bytes);
  }

  return FW_OK;
}

error8 controller_poll(Controller* ctl, const i32 timeout_ms) {
  if (ctl == NULL)
    return FW_ERR_NULL;
  if (ctl->events == NULL)
    return FW_ERR_INVAL;

  const int n = ring_buffer__poll(ctl->events, timeout_ms);
  if (n == -EINTR)
    return FW_ERR_AGAIN;
  if (n < 0)
    return FW_ERR_RB_POLL;

  return FW_OK;
}

void controller_free(Controller* ctl) {
  if (ctl == NULL)
    return;

  if (ctl->events != NULL) {
    ring_buffer__free(ctl->events);
    ctl->events = NULL;
  }

  if (ctl->arena != NULL) {
    arena_destroy(ctl->arena);
    ctl->arena = NULL;
  }

  ctl->fw      = NULL;
  ctl->s_rules = 0;
  ctl->running = false;
}

// ================# PRIVATE #================

error8 __controller_parse_line(Controller* ctl, const str8 line, const u32 rule_id) {
  /* Tokens point into the arena buffer that holds the file, so no copies.
   * A fixed array avoids the vendored vector's init/append semantics: there
   * s_vector is the capacity (pre-filled), not the number of appended items. */
  enum { MAX_ARGS = 8 };
  str8 tokens[MAX_ARGS];

  u64 n = 0;
  u64 i = 0;
  while (i < line.s_str) {
    while (i < line.s_str && (line.str[i] == ' ' || line.str[i] == '\t'))
      i++;

    const u64 start = i;
    while (i < line.s_str && line.str[i] != ' ' && line.str[i] != '\t')
      i++;

    if (i > start) {
      if (n >= MAX_ARGS)
        return FW_ERR_RULE_SYNTAX;
      tokens[n++] = string8_create(i - start, line.str + start);
    }
  }

  if (n == 0)
    return FW_OK;

  /* A read-only view: the handlers only use s_vector and array. */
  const vector(str8) args = { .s_vector = n, .capacity = n, .array = tokens };

  const str8 kind = vector_get(str8, &args, 0);

  if (__str8_eq(kind, "cidr"))
    return __controller_rule_cidr(ctl, &args, rule_id);
  if (__str8_eq(kind, "port"))
    return __controller_rule_port(ctl, &args, rule_id);
  if (__str8_eq(kind, "rate"))
    return __controller_rule_rate(ctl, &args, rule_id);
  if (__str8_eq(kind, "connect"))
    return __controller_rule_connect(ctl, &args, rule_id);
  if (__str8_eq(kind, "bind"))
    return __controller_rule_bind(ctl, &args, rule_id);

  return FW_ERR_RULE_SYNTAX;
}

error8 __controller_rule_cidr(Controller* ctl, const vector(str8)* args, const u32 rule_id) {
  if (args->s_vector != 2)
    return FW_ERR_RULE_SYNTAX;

  FwCidrKey key = {0};
  error8 err = maps_cidr_parse(vector_get(str8, args, 1), &key);
  if (err != FW_OK)
    return err;

  const i32 fd = firewall_map_fd(ctl->fw, FW_MAP_CIDR);
  if (fd < 0)
    return FW_ERR_INVAL;

  const FwRule rule = { .id = rule_id };
  if (bpf_map_update_elem(fd, &key, &rule, BPF_ANY) != 0)
    return FW_ERR_MAP_UPDATE;

  return FW_OK;
}

error8 __controller_rule_port(Controller* ctl, const vector(str8)* args, const u32 rule_id) {
  if (args->s_vector != 3)
    return FW_ERR_RULE_SYNTAX;

  u8 proto = 0;
  error8 err = maps_proto_parse(vector_get(str8, args, 1), &proto);
  if (err != FW_OK)
    return err;

  u64 port = 0;
  err = __str8_u64(vector_get(str8, args, 2), &port);
  if (err != FW_OK)
    return err;
  if (port > 65535)
    return FW_ERR_RULE_BAD_PORT;

  const i32 fd = firewall_map_fd(ctl->fw, FW_MAP_PORTS);
  if (fd < 0)
    return FW_ERR_INVAL;

  const FwPortKey key  = { .port = (u16)port, .proto = proto, .pad = 0 };
  const FwRule    rule = { .id = rule_id };

  if (bpf_map_update_elem(fd, &key, &rule, BPF_ANY) != 0)
    return FW_ERR_MAP_UPDATE;

  return FW_OK;
}

error8 __controller_rule_rate(Controller* ctl, const vector(str8)* args, const u32 rule_id) {
  if (args->s_vector != 3)
    return FW_ERR_RULE_SYNTAX;

  u64 rate = 0;
  u64 burst = 0;

  error8 err = __str8_u64(vector_get(str8, args, 1), &rate);
  if (err != FW_OK)
    return err;

  err = __str8_u64(vector_get(str8, args, 2), &burst);
  if (err != FW_OK)
    return err;

  if (rate == 0 || burst == 0)
    return FW_ERR_RULE_SYNTAX;

  const i32 fd = firewall_map_fd(ctl->fw, FW_MAP_RATE_CFG);
  if (fd < 0)
    return FW_ERR_INVAL;

  const u32 zero = 0;
  const FwRateCfg cfg = {
    .rate    = rate,
    .burst   = burst,
    .rule_id = rule_id,
    .pad     = 0,
  };

  if (bpf_map_update_elem(fd, &zero, &cfg, BPF_ANY) != 0)
    return FW_ERR_MAP_UPDATE;

  return FW_OK;
}

error8 __controller_rule_connect(Controller* ctl, const vector(str8)* args, const u32 rule_id) {
  /* Layer 2 maps (fw_cg_connect) are not declared yet. */
  (void)ctl; (void)args; (void)rule_id;
  return FW_ERR_UNSUPPORTED;
}

error8 __controller_rule_bind(Controller* ctl, const vector(str8)* args, const u32 rule_id) {
  /* Layer 2 maps (fw_cg_bind) are not declared yet. */
  (void)ctl; (void)args; (void)rule_id;
  return FW_ERR_UNSUPPORTED;
}

error8 __controller_cgroup_id(const str8 path, u64* cgroup_id) {
  if (path.str == NULL || cgroup_id == NULL)
    return FW_ERR_NULL;

  char buf[PATH_MAX];
  if (path.s_str == 0 || path.s_str >= sizeof(buf))
    return FW_ERR_INVAL;

  memcpy(buf, path.str, path.s_str);
  buf[path.s_str] = '\0';

  struct stat st;
  if (stat(buf, &st) != 0)
    return FW_ERR_NOT_FOUND;

  *cgroup_id = (u64)st.st_ino;
  return FW_OK;
}

i32 __controller_on_event(void* ctx, void* data, u64 s_data) {
  if (s_data < sizeof(FwEvent))
    return 0; /* ignore, never stop polling */

  const FwEvent* event = data;
  (void)ctx;

  char saddr[INET_ADDRSTRLEN];
  char daddr[INET_ADDRSTRLEN];

  const struct in_addr src = { .s_addr = event->saddr };
  const struct in_addr dst = { .s_addr = event->daddr };

  if (inet_ntop(AF_INET, &src, saddr, sizeof(saddr)) == NULL)
    saddr[0] = '\0';
  if (inet_ntop(AF_INET, &dst, daddr, sizeof(daddr)) == NULL)
    daddr[0] = '\0';

  fprintf(stderr, "drop rule=%u reason=%s %s:%u -> %s:%u proto=%u\n",
          event->rule_id,
          __controller_reason(event->reason),
          saddr, event->sport,
          daddr, event->dport,
          event->proto);

  return 0;
}
