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

/* "<tcp|udp> <port>" at args[i], args[i+1]. */
static error8 __controller_port_key(const vector(str8)* args, const u64 i, FwPortKey* key) {
  u8 proto = 0;
  error8 err = maps_proto_parse(vector_get(str8, args, i), &proto);
  if (err != FW_OK)
    return err;

  u64 port = 0;
  err = __str8_u64(vector_get(str8, args, i + 1), &port);
  if (err != FW_OK)
    return FW_ERR_RULE_BAD_PORT;
  if (port > 65535)
    return FW_ERR_RULE_BAD_PORT;

  *key = (FwPortKey){ .port = (u16)port, .proto = proto, .pad = 0 };
  return FW_OK;
}

static error8 __controller_put(Controller* ctl, const FwMap map, const void* key, const u32 rule_id) {
  const i32 fd = firewall_map_fd(ctl->fw, map);
  if (fd < 0)
    return FW_ERR_INVAL;

  const FwRule rule = { .id = rule_id, .gen = ctl->gen };
  if (bpf_map_update_elem(fd, key, &rule, BPF_ANY) != 0)
    return errno == E2BIG ? FW_ERR_MAP_FULL : FW_ERR_MAP_UPDATE;

  return FW_OK;
}

static const char* __controller_reason(const u8 reason) {
  switch (reason) {
    case FW_REASON_CIDR: return "cidr";
    case FW_REASON_PORT: return "port";
    case FW_REASON_RATE: return "rate";
    case FW_REASON_CONNECT: return "connect";
    case FW_REASON_BIND: return "bind";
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

  /* Pass 1: validate everything, touch nothing. A bad file keeps the old policy. */
  u32 s_rules = 0;
  ctl->dry_run = true;
  error8 err = __controller_parse_file(ctl, buf, s_read, &s_rules);
  ctl->dry_run = false;
  if (err != FW_OK)
    return err;

  if (s_rules > firewall_map_max(ctl->fw, FW_MAP_COUNTERS))
    return FW_ERR_RULE_TOO_MANY;

  /* Rule ids are line positions: after a reload an id may name another rule. */
  err = __controller_reset_counters(ctl, ctl->s_rules);
  if (err != FW_OK)
    return err;

  /* Pass 2: write the new generation over the old one, then sweep the old. */
  ctl->gen++;
  err = __controller_parse_file(ctl, buf, s_read, &s_rules);
  if (err != FW_OK)
    return err;
  ctl->s_rules = s_rules;

  const FwMap swept[] = { FW_MAP_CIDR, FW_MAP_PORTS, FW_MAP_CG_CONNECT, FW_MAP_CG_GUARD, FW_MAP_CG_BIND };
  for (u64 i = 0; i < sizeof(swept) / sizeof(swept[0]); i++) {
    err = __controller_sweep(ctl, swept[i]);
    if (err != FW_OK)
      return err;
  }

  /* No `rate` line in this load: disable the limiter (rate 0 = off). */
  const i32 fd_rate = firewall_map_fd(ctl->fw, FW_MAP_RATE_CFG);
  const u32 zero = 0;
  FwRateCfg cfg = {0};
  if (fd_rate < 0 || bpf_map_lookup_elem(fd_rate, &zero, &cfg) != 0)
    return FW_ERR_MAP_LOOKUP;
  if (cfg.gen != ctl->gen) {
    const FwRateCfg off = { .gen = ctl->gen };
    if (bpf_map_update_elem(fd_rate, &zero, &off, BPF_ANY) != 0)
      return FW_ERR_MAP_UPDATE;
  }

  return FW_OK;
}

error8 __controller_parse_file(Controller* ctl, const u8* buf, const u64 s_read, u32* s_rules) {
  u32 rule_id = 0;
  u64
    pos    = 0,
    lineno = 0;

  while (pos < s_read) {
    lineno++;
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

    const str8 line = string8_create(end - start, (u8*)buf + start);
    if (line.s_str == 0 || line.str[0] == '#')
      continue;

    if (rule_id == UINT32_MAX)
      return FW_ERR_RULE_TOO_MANY;

    const error8 err = __controller_parse_line(ctl, line, rule_id);
    if (err != FW_OK) {
      error_emitf("fw: rules line %llu: %.*s: '%.*s'",
                  (unsigned long long)lineno, STR8_FMT(error_str(err)), STR8_FMT(line));
      return err;
    }

    rule_id++;
  }

  *s_rules = rule_id;
  return FW_OK;
}

error8 controller_dump_counters(Controller* ctl, FILE* file) {
  if (ctl == NULL || file == NULL)
    return FW_ERR_NULL;

  const i32 fd = firewall_map_fd(ctl->fw, FW_MAP_COUNTERS);
  if (fd < 0)
    return FW_ERR_INVAL;

  /* Only rules that matched: a 100k-rule load would otherwise print 100k lines. */
  for (u32 rule_id = 0; rule_id < ctl->s_rules; rule_id++) {
    FwCounter counter = {0};
    const error8 err = maps_counter_sum(fd, rule_id, &counter);
    if (err != FW_OK)
      return err;
    if (counter.packets == 0)
      continue;

    fprintf(file, "rule %u: %llu packets, %llu bytes\n",
            rule_id,
            (unsigned long long)counter.packets,
            (unsigned long long)counter.bytes);
  }

  FwCounter lost = {0};
  const error8 err = maps_counter_sum(firewall_map_fd(ctl->fw, FW_MAP_STATS), FW_STAT_RB_LOST, &lost);
  if (err != FW_OK)
    return err;

  fprintf(file, "drop log: %llu events lost (ring buffer full)\n",
          (unsigned long long)lost.packets);
  fflush(file);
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

  if (ctl->dry_run)
    return FW_OK;

  return __controller_put(ctl, FW_MAP_CIDR, &key, rule_id);
}

error8 __controller_rule_port(Controller* ctl, const vector(str8)* args, const u32 rule_id) {
  if (args->s_vector != 3)
    return FW_ERR_RULE_SYNTAX;

  FwPortKey key = {0};
  const error8 err = __controller_port_key(args, 1, &key);
  if (err != FW_OK || ctl->dry_run)
    return err;

  return __controller_put(ctl, FW_MAP_PORTS, &key, rule_id);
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

  if (ctl->dry_run)
    return FW_OK;

  const i32 fd = firewall_map_fd(ctl->fw, FW_MAP_RATE_CFG);
  if (fd < 0)
    return FW_ERR_INVAL;

  const u32 zero = 0;
  const FwRateCfg cfg = {
    .rate    = rate,
    .burst   = burst,
    .rule_id = rule_id,
    .gen     = ctl->gen,
  };

  if (bpf_map_update_elem(fd, &zero, &cfg, BPF_ANY) != 0)
    return FW_ERR_MAP_UPDATE;

  return FW_OK;
}

error8 __controller_rule_connect(Controller* ctl, const vector(str8)* args, const u32 rule_id) {
  /* connect <cgroup-path> <a.b.c.d/len> [<tcp|udp> <port>] */
  if (args->s_vector != 3 && args->s_vector != 5)
    return FW_ERR_RULE_SYNTAX;

  /* A layer 2 rule without layer 2 attached would load but never apply. */
  if (!firewall_layer2(ctl->fw))
    return FW_ERR_UNSUPPORTED;

  u64 cgroup_id = 0;
  error8 err = __controller_cgroup_id(vector_get(str8, args, 1), &cgroup_id);
  if (err != FW_OK)
    return err;

  FwCidrKey net = {0};
  err = maps_cidr_parse(vector_get(str8, args, 2), &net);
  if (err != FW_OK)
    return err;

  FwPortKey port = {0}; /* no port: proto = port = 0, the whole network */
  if (args->s_vector == 5) {
    err = __controller_port_key(args, 3, &port);
    if (err != FW_OK)
      return err;
  }

  if (ctl->dry_run)
    return FW_OK;

  const FwDstKey dst = {
    .prefixlen = FW_DST_FIXED_BITS + net.prefixlen,
    .port      = port.port,
    .proto     = port.proto,
    .pad       = 0,
    .addr      = net.addr,
  };

  FwCgroupKey key = {0}; /* zeroes pad: hash keys compare byte-for-byte */
  key.cgroup_id = cgroup_id;
  key.dst       = dst;

  err = __controller_put(ctl, FW_MAP_CG_CONNECT, &key, rule_id);
  if (err != FW_OK)
    return err;

  /* Guard the destination; with several connect rules for it, the last one takes the denies. */
  const i32 fd = firewall_map_fd(ctl->fw, FW_MAP_CG_GUARD);
  if (fd < 0)
    return FW_ERR_INVAL;

  const FwGuard guard = { .rule = { .id = rule_id, .gen = ctl->gen }, .dst = dst };
  if (bpf_map_update_elem(fd, &dst, &guard, BPF_ANY) != 0)
    return errno == E2BIG ? FW_ERR_MAP_FULL : FW_ERR_MAP_UPDATE;

  return FW_OK;
}

error8 __controller_rule_bind(Controller* ctl, const vector(str8)* args, const u32 rule_id) {
  if (args->s_vector != 3)
    return FW_ERR_RULE_SYNTAX;

  if (!firewall_layer2(ctl->fw))
    return FW_ERR_UNSUPPORTED;

  FwPortKey key = {0};
  const error8 err = __controller_port_key(args, 1, &key);
  if (err != FW_OK || ctl->dry_run)
    return err;

  return __controller_put(ctl, FW_MAP_CG_BIND, &key, rule_id);
}

error8 __controller_sweep(Controller* ctl, const FwMap map) {
  const i32 fd = firewall_map_fd(ctl->fw, map);
  if (fd < 0)
    return FW_ERR_INVAL;

  /* Big enough for any rule-map key (FwCgroupKey, 24 bytes, is the largest). */
  u8 key[32] = {0};
  u8 next[32] = {0};
  _Static_assert(sizeof(FwCgroupKey) <= sizeof(key), "sweep key buffer too small");

  /* Fetch the next key before deleting the current one: get_next_key on a
   * deleted key restarts from the first entry. */
  bool have = bpf_map_get_next_key(fd, NULL, key) == 0;
  while (have) {
    have = bpf_map_get_next_key(fd, key, next) == 0;

    /* Every rule-map value starts with an FwRule; FwGuard is the largest. */
    union { FwRule rule; FwGuard guard; } value = {0};
    if (bpf_map_lookup_elem(fd, key, &value) == 0 && value.rule.gen != ctl->gen)
      if (bpf_map_delete_elem(fd, key) != 0 && errno != ENOENT)
        return FW_ERR_MAP_UPDATE;

    memcpy(key, next, sizeof(key));
  }

  return FW_OK;
}

error8 __controller_reset_counters(Controller* ctl, const u32 s_rules) {
  if (s_rules == 0)
    return FW_OK;

  const i32 fd = firewall_map_fd(ctl->fw, FW_MAP_COUNTERS);
  const u32 s_values = maps_percpu_size(sizeof(FwCounter));
  if (fd < 0 || s_values == 0)
    return FW_ERR_INVAL;

  void* zeros = calloc(1, s_values);
  if (zeros == NULL)
    return FW_ERR_NOMEM;

  error8 err = FW_OK;
  for (u32 rule_id = 0; rule_id < s_rules; rule_id++) {
    if (bpf_map_update_elem(fd, &rule_id, zeros, BPF_ANY) != 0) {
      err = FW_ERR_MAP_UPDATE;
      break;
    }
  }

  free(zeros);
  return err;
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
  if (stat(buf, &st) != 0 || !S_ISDIR(st.st_mode))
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

  if (event->cgroup_id != 0) /* layer 2: a socket call was denied, no packet exists */
    info_emitf("deny rule=%u reason=%s cgroup=%llu -> %s:%u proto=%u",
               event->rule_id,
               __controller_reason(event->reason),
               (unsigned long long)event->cgroup_id,
               event->daddr != 0 ? daddr : "*", event->dport,
               event->proto);
  else
    info_emitf("drop rule=%u reason=%s %s:%u -> %s:%u proto=%u",
               event->rule_id,
               __controller_reason(event->reason),
               saddr, event->sport,
               daddr, event->dport,
               event->proto);

  /* One frame per event: a flood never builds a frame bigger than the journal's arena node. */
  journal_flush();

  return 0;
}
