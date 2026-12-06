#include "firewall_private.h"

// ================# PRIVATE HELPERS #================

/* Copy a str8 into a NUL-terminated path/ifname buffer. */
static error8 __firewall_cstr(const str8 str, char* buf, const u64 s_buf) {
  if (str.str == NULL || buf == NULL || s_buf == 0)
    return FW_ERR_NULL;
  if (str.s_str == 0 || str.s_str >= s_buf)
    return FW_ERR_INVAL;

  memcpy(buf, str.str, str.s_str);
  buf[str.s_str] = '\0';
  return FW_OK;
}

static error8 __firewall_pin_path(const Firewall* fw, const char* name, char* path, const u64 s_path) {
  const i32 n = snprintf(path, s_path, "%.*s/%s",
                         (i32)fw->opts.pin_dir.s_str,
                         (char*)fw->opts.pin_dir.str,
                         name);
  if (n < 0 || (u64)n >= s_path)
    return FW_ERR_PIN;
  return FW_OK;
}

/* A path that already exists holds a previous run's object, not this run's: pinning over it
 * silently would leave tools (and an attacker) looking at maps the firewall no longer uses. */
static void __firewall_pin_error(const char* path, const i32 ret) {
  if (ret == -EEXIST)
    error_emitf("fw: pin %s: already pinned by a previous run (remove the pin directory)", path);
  else
    error_emitf("fw: pin %s: %s", path, strerror(-ret));
}

/* Per hook: its program, attach type and pin name. */
static struct bpf_program* __firewall_hook_prog(const Firewall* fw, const u32 hook) {
  switch (hook) {
    case FW_CG_CONNECT4: return fw->skel->progs.fw_connect4;
    case FW_CG_CONNECT6: return fw->skel->progs.fw_connect6;
    case FW_CG_SENDMSG4: return fw->skel->progs.fw_sendmsg4;
    case FW_CG_SENDMSG6: return fw->skel->progs.fw_sendmsg6;
    case FW_CG_BIND4:    return fw->skel->progs.fw_bind4;
    case FW_CG_BIND6:    return fw->skel->progs.fw_bind6;
    default:             return NULL;
  }
}

static const struct { enum bpf_attach_type type; const char* pin; } fw_cg_hooks[FW_CG_HOOKS] = {
  [FW_CG_CONNECT4] = { BPF_CGROUP_INET4_CONNECT, "link_connect4" },
  [FW_CG_CONNECT6] = { BPF_CGROUP_INET6_CONNECT, "link_connect6" },
  [FW_CG_SENDMSG4] = { BPF_CGROUP_UDP4_SENDMSG,  "link_sendmsg4" },
  [FW_CG_SENDMSG6] = { BPF_CGROUP_UDP6_SENDMSG,  "link_sendmsg6" },
  [FW_CG_BIND4]    = { BPF_CGROUP_INET4_BIND,    "link_bind4" },
  [FW_CG_BIND6]    = { BPF_CGROUP_INET6_BIND,    "link_bind6" },
};

static struct bpf_map* __firewall_map(const Firewall* fw, const FwMap map);

// ================# PUBLIC #================

error8 firewall_open(Firewall** fw, const FirewallOpts* opts) {
  if (fw == NULL || opts == NULL)
    return FW_ERR_NULL;

  *fw = NULL;

  Firewall* f = calloc(1, sizeof(*f));
  if (f == NULL)
    return FW_ERR_NOMEM;

  f->skel = fw_bpf__open();
  if (f->skel == NULL) {
    error_emitf("fw: open bpf object: %s", strerror(errno));
    free(f);
    return FW_ERR_BPF_OPEN;
  }

  f->ifindex   = 0;
  f->cgroup_fd = -1;
  f->opts      = *opts;

  error8 err = __firewall_resize(f);
  if (err != FW_OK) {
    firewall_close(f);
    return err;
  }

  /* The verifier runs here: every program in the linked object is checked. */
  const i32 ret = fw_bpf__load(f->skel);
  if (ret != 0) {
    error_emitf("fw: load: %s (the verifier log, if any, is above)", strerror(-ret));
    firewall_close(f);
    /* -EPERM means the process lacks CAP_BPF; anything else is a load error. */
    return ret == -EPERM ? FW_ERR_PERM : FW_ERR_BPF_LOAD;
  }

  debug_info_emitf("fw: loaded, map sizes cidr=%u ports=%u cgroup=%u counters=%u",
                   bpf_map__max_entries(f->skel->maps.fw_cidr),
                   bpf_map__max_entries(f->skel->maps.fw_ports),
                   bpf_map__max_entries(f->skel->maps.fw_cg_connect),
                   bpf_map__max_entries(f->skel->maps.fw_counters));

  *fw = f;
  return FW_OK;
}

error8 firewall_attach(Firewall* fw) {
  if (fw == NULL || fw->skel == NULL)
    return FW_ERR_NULL;

  error8 err = __firewall_attach_xdp(fw);
  if (err != FW_OK)
    return err;

  err = __firewall_attach_cg(fw);
  if (err != FW_OK) {
    /* Layer 2 failed: do not leave a half-attached firewall behind. */
    __firewall_detach_xdp(fw);
    return err;
  }

  return FW_OK;
}

error8 firewall_verify(Firewall* fw, u32* repaired) {
  if (fw == NULL || fw->skel == NULL || repaired == NULL)
    return FW_ERR_NULL;

  /* XDP: is our program still the one on the interface, in our mode? */
  const u32 xdp_id = __firewall_prog_id(fw->skel->progs.fw_xdp);
  LIBBPF_OPTS(bpf_xdp_query_opts, query);
  const u32 live = bpf_xdp_query(fw->ifindex, 0, &query) != 0 ? 0
                 : fw->opts.xdp_generic ? query.skb_prog_id : query.drv_prog_id;

  if (xdp_id != 0 && live != xdp_id) {
    __firewall_detach_xdp(fw);
    error8 err = __firewall_attach_xdp(fw);
    if (err != FW_OK)
      return err;
    (*repaired)++;
  }

  if (fw->cgroup_fd < 0)
    return FW_OK; /* layer 1 only */

  /* cgroup: is each hook's program still attached to our cgroup? */
  for (u32 hook = 0; hook < FW_CG_HOOKS; hook++) {
    const u32 id = __firewall_prog_id(__firewall_hook_prog(fw, hook));

    u32 ids[64];
    u32 n = sizeof(ids) / sizeof(ids[0]);
    if (bpf_prog_query(fw->cgroup_fd, fw_cg_hooks[hook].type, 0, NULL, ids, &n) != 0)
      n = 0;

    bool found = false;
    for (u32 i = 0; i < n && !found; i++)
      found = ids[i] == id;
    if (found || id == 0)
      continue;

    if (fw->cg[hook] != NULL) {
      bpf_link__destroy(fw->cg[hook]); /* defunct after an outside detach */
      fw->cg[hook] = NULL;
    }
    error8 err = __firewall_attach_hook(fw, hook);
    if (err != FW_OK)
      return err;
    (*repaired)++;
  }

  return FW_OK;
}

error8 firewall_pin(Firewall* fw) {
  if (fw == NULL || fw->skel == NULL)
    return FW_ERR_NULL;

  if (fw->opts.pin_dir.str == NULL || fw->opts.pin_dir.s_str == 0)
    return FW_OK; /* pinning not requested */

  char dir[PATH_MAX];
  error8 err = __firewall_cstr(fw->opts.pin_dir, dir, sizeof(dir));
  if (err != FW_OK)
    return FW_ERR_PIN;

  /* 0700: only root reaches the pinned maps by path (the tamper surface of M5). */
  if (mkdir(dir, 0700) != 0 && errno != EEXIST)
    return __firewall_errno(-errno, FW_ERR_PIN);

  for (u32 m = 0; m < FW_MAP_COUNT; m++) {
    struct bpf_map* map = __firewall_map(fw, (FwMap)m);
    if (map == NULL)
      continue;
    err = __firewall_pin_map(fw, map);
    if (err != FW_OK)
      return err;
  }

  /* A pinned link keeps the program attached after the controller exits.
   * Generic (SKB) mode is attached without a bpf_link, so it cannot be pinned. */
  struct { struct bpf_link* link; const char* name; } links[1 + FW_CG_HOOKS] = {
    { fw->xdp, "link_xdp" },
  };
  for (u32 hook = 0; hook < FW_CG_HOOKS; hook++)
    links[1 + hook] = (typeof(links[0])){ fw->cg[hook], fw_cg_hooks[hook].pin };

  for (u64 i = 0; i < sizeof(links) / sizeof(links[0]); i++) {
    if (links[i].link == NULL)
      continue;

    char path[PATH_MAX];
    err = __firewall_pin_path(fw, links[i].name, path, sizeof(path));
    if (err != FW_OK)
      return err;

    const i32 ret = bpf_link__pin(links[i].link, path);
    if (ret != 0) {
      __firewall_pin_error(path, ret);
      return __firewall_errno(ret, FW_ERR_PIN);
    }

    debug_info_emitf("fw: pinned %s", path);
  }

  return FW_OK;
}

void firewall_close(Firewall* fw) {
  if (fw == NULL)
    return;

  __firewall_detach_xdp(fw);

  for (u32 hook = 0; hook < FW_CG_HOOKS; hook++)
    if (fw->cg[hook] != NULL)
      bpf_link__destroy(fw->cg[hook]);

  if (fw->cgroup_fd >= 0)
    close(fw->cgroup_fd);

  if (fw->skel != NULL)
    fw_bpf__destroy(fw->skel);

  free(fw);
}

static struct bpf_map* __firewall_map(const Firewall* fw, const FwMap map) {
  if (fw == NULL || fw->skel == NULL)
    return NULL;

  switch (map) {
    case FW_MAP_CIDR:        return fw->skel->maps.fw_cidr;
    case FW_MAP_CIDR6:       return fw->skel->maps.fw_cidr6;
    case FW_MAP_PORTS:       return fw->skel->maps.fw_ports;
    case FW_MAP_RATE_CFG:    return fw->skel->maps.fw_rate_cfg;
    case FW_MAP_RATE:        return fw->skel->maps.fw_rate;
    case FW_MAP_RATE6:       return fw->skel->maps.fw_rate6;
    case FW_MAP_RATE_GLOBAL: return fw->skel->maps.fw_rate_global;
    case FW_MAP_CG_CONNECT:  return fw->skel->maps.fw_cg_connect;
    case FW_MAP_CG_GUARD:    return fw->skel->maps.fw_cg_guard;
    case FW_MAP_CG_BIND:     return fw->skel->maps.fw_cg_bind;
    case FW_MAP_COUNTERS:    return fw->skel->maps.fw_counters;
    case FW_MAP_EVENTS:      return fw->skel->maps.fw_events;
    case FW_MAP_STATS:       return fw->skel->maps.fw_stats;
    default:                 return NULL;
  }
}

i32 firewall_map_fd(const Firewall* fw, const FwMap map) {
  struct bpf_map* m = __firewall_map(fw, map);
  return m == NULL ? -1 : bpf_map__fd(m);
}

u32 firewall_map_max(const Firewall* fw, const FwMap map) {
  struct bpf_map* m = __firewall_map(fw, map);
  return m == NULL ? 0 : bpf_map__max_entries(m);
}

bool firewall_layer2(const Firewall* fw) {
  /* What was asked for, not what is attached: rules load before attach. */
  return fw != NULL && fw->opts.cgroup_path.str != NULL && fw->opts.cgroup_path.s_str != 0;
}

// ================# PRIVATE #================

error8 __firewall_resize(Firewall* fw) {
  if (fw == NULL || fw->skel == NULL)
    return FW_ERR_NULL;

  const u64
    s_cidr   = fw->opts.s_cidr   ? fw->opts.s_cidr   : FW_MAX_CIDR,
    s_ports  = fw->opts.s_ports  ? fw->opts.s_ports  : FW_MAX_PORTS,
    s_rate   = fw->opts.s_rate   ? fw->opts.s_rate   : FW_MAX_RATE,
    s_cgroup = fw->opts.s_cgroup ? fw->opts.s_cgroup : FW_MAX_CGROUP;

  /* Every rule owns one counter slot, so the counters must hold as many rules
   * as the rule maps can: cidr (v4 + v6) + port + connect + bind + the two rate rules. */
  const u64 s_counters = 2 * s_cidr + s_ports + s_cgroup + s_ports + FW_RATE_SLOTS;
  if (s_counters > UINT32_MAX)
    return FW_ERR_BPF_RESIZE;

  /* max_entries is fixed when the map is created, so this must run before load. */
  struct { struct bpf_map* map; u32 s_entries; } maps[] = {
    { fw->skel->maps.fw_cidr,       (u32)s_cidr     },
    { fw->skel->maps.fw_cidr6,      (u32)s_cidr     },
    { fw->skel->maps.fw_ports,      (u32)s_ports    },
    { fw->skel->maps.fw_rate,       (u32)s_rate     },
    { fw->skel->maps.fw_rate6,      (u32)s_rate     },
    { fw->skel->maps.fw_cg_connect, (u32)s_cgroup   },
    { fw->skel->maps.fw_cg_guard,   (u32)s_cgroup   },
    { fw->skel->maps.fw_cg_bind,    (u32)s_ports    },
    { fw->skel->maps.fw_counters,   (u32)s_counters },
  };

  for (u64 i = 0; i < sizeof(maps) / sizeof(maps[0]); i++) {
    if (maps[i].map == NULL)
      return FW_ERR_BPF_RESIZE;

    if (bpf_map__set_max_entries(maps[i].map, maps[i].s_entries) != 0)
      return FW_ERR_BPF_RESIZE;
  }

  return FW_OK;
}

error8 __firewall_attach_xdp(Firewall* fw) {
  if (fw == NULL || fw->skel == NULL)
    return FW_ERR_NULL;

  char ifname[IF_NAMESIZE];
  if (__firewall_cstr(fw->opts.ifname, ifname, sizeof(ifname)) != FW_OK)
    return FW_ERR_IFINDEX;

  const u32 ifindex = if_nametoindex(ifname);
  if (ifindex == 0) {
    error_emitf("fw: interface %s: %s", ifname, strerror(errno));
    return FW_ERR_IFINDEX;
  }

  fw->ifindex = (i32)ifindex;

  const i32 prog_fd = bpf_program__fd(fw->skel->progs.fw_xdp);
  if (prog_fd < 0)
    return FW_ERR_XDP_ATTACH;

  if (fw->opts.xdp_generic) {
    /* bpf_program__attach_xdp() has no mode flags, so generic mode needs the
     * low-level netlink API. It returns no bpf_link, hence xdp_direct. */
    const i32 err = bpf_xdp_attach(fw->ifindex, prog_fd, XDP_FLAGS_SKB_MODE, NULL);
    if (err != 0) {
      error_emitf("fw: attach generic xdp to %s: %s", ifname, strerror(-err));
      return __firewall_errno(err, FW_ERR_XDP_ATTACH);
    }

    fw->xdp_direct = true;
    return FW_OK;
  }

  fw->xdp = bpf_program__attach_xdp(fw->skel->progs.fw_xdp, fw->ifindex);
  const i64 err = libbpf_get_error(fw->xdp);
  if (err != 0) {
    error_emitf("fw: attach xdp to %s: %s", ifname, strerror((i32)-err));
    fw->xdp = NULL;
    return FW_ERR_XDP_ATTACH;
  }

  /* A link attach without mode flags silently falls back to generic mode when
   * the driver has no native XDP; benchmarks must know, so refuse it. */
  LIBBPF_OPTS(bpf_xdp_query_opts, query);
  if (bpf_xdp_query(fw->ifindex, 0, &query) != 0 || query.attach_mode != XDP_ATTACHED_DRV) {
    warn_emitf("fw: %s attached xdp in mode %u, not native (%u)", ifname, query.attach_mode, XDP_ATTACHED_DRV);
    bpf_link__destroy(fw->xdp);
    fw->xdp = NULL;
    return FW_ERR_XDP_MODE;
  }

  return FW_OK;
}

void __firewall_detach_xdp(Firewall* fw) {
  if (fw->xdp != NULL) {
    bpf_link__destroy(fw->xdp);
    fw->xdp = NULL;
  } else if (fw->xdp_direct) {
    bpf_xdp_detach(fw->ifindex, XDP_FLAGS_SKB_MODE, NULL);
    fw->xdp_direct = false;
  }
}

error8 __firewall_attach_hook(Firewall* fw, const u32 hook) {
  struct bpf_program* prog = __firewall_hook_prog(fw, hook);
  struct bpf_link* link = bpf_program__attach_cgroup(prog, fw->cgroup_fd);
  const i64 err = libbpf_get_error(link);
  if (err != 0) {
    error_emitf("fw: attach %s: %s", bpf_program__name(prog), strerror((i32)-err));
    return FW_ERR_CGROUP_ATTACH;
  }

  fw->cg[hook] = link;
  return FW_OK;
}

error8 __firewall_attach_cg(Firewall* fw) {
  if (fw == NULL || fw->skel == NULL)
    return FW_ERR_NULL;

  /* Layer 2 is optional: without a cgroup only layer 1 runs. */
  if (!firewall_layer2(fw))
    return FW_OK;

  char path[PATH_MAX];
  if (__firewall_cstr(fw->opts.cgroup_path, path, sizeof(path)) != FW_OK)
    return FW_ERR_CGROUP_OPEN;

  const i32 fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (fd < 0) {
    error_emitf("fw: open cgroup %s: %s", path, strerror(errno));
    return __firewall_errno(-errno, FW_ERR_CGROUP_OPEN);
  }

  fw->cgroup_fd = fd;

  /* On failure the links attached so far stay in fw; firewall_close detaches them. */
  for (u32 hook = 0; hook < FW_CG_HOOKS; hook++) {
    error8 err = __firewall_attach_hook(fw, hook);
    if (err != FW_OK)
      return err;
  }

  return FW_OK;
}

u32 __firewall_prog_id(struct bpf_program* prog) {
  if (prog == NULL)
    return 0;

  struct bpf_prog_info info = {0};
  u32 s_info = sizeof(info);
  if (bpf_prog_get_info_by_fd(bpf_program__fd(prog), &info, &s_info) != 0)
    return 0;
  return info.id;
}

error8 __firewall_pin_map(const Firewall* fw, struct bpf_map* map) {
  if (fw == NULL || map == NULL)
    return FW_ERR_NULL;

  char path[PATH_MAX];
  error8 err = __firewall_pin_path(fw, bpf_map__name(map), path, sizeof(path));
  if (err != FW_OK)
    return err;

  const i32 ret = bpf_map__pin(map, path);
  if (ret != 0) {
    __firewall_pin_error(path, ret);
    return __firewall_errno(ret, FW_ERR_PIN);
  }

  debug_info_emitf("fw: pinned %s", path);

  return FW_OK;
}

error8 __firewall_errno(const i32 err, const error8 fallback) {
  switch (-err) {
    case 0: {
      return FW_OK;
    }
    case EPERM:
    case EACCES: {
      return FW_ERR_PERM;
    }
    case ENOMEM: {
      return FW_ERR_NOMEM;
    }
    case ENOENT: {
      return FW_ERR_NOT_FOUND;
    }
    case EINVAL: {
      return FW_ERR_INVAL;
    }
    default: {
      return fallback;
    }
  }
}
