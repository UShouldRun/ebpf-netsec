#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <getopt.h>
#include <errno.h>
#include <time.h>
#include <limits.h>

#include "firewall.h"
#include "controller.h"
#include "journal.h"

/**
 * @file main.c
 * @brief fw: two-layer eBPF firewall controller
 *
 * usage: fw -i <ifname> -r <rules> [-c <cgroup-path>] [-p <pin-dir>] [-k] [-g] [-n <s_cidr>] [-t <secs>] [-v]
 *
 * Fail-closed: the links are pinned (default FW_PIN_ROOT/<ifname>), so a crash or kill -9 leaves
 * the firewall enforcing its last policy, and the next fw takes it over in place. SIGINT/SIGTERM
 * is a deliberate stop and removes the firewall, unless -k keeps it.
 *
 * Messages go through the journal (OdenJournal): flushed to stderr after each step.
 *
 * Signals: SIGINT/SIGTERM stop, SIGHUP reloads the rule file, SIGUSR1 prints the counters.
 */

#define FW_PIN_ROOT "/sys/fs/bpf/fw"

static Controller ctl;
static volatile sig_atomic_t want_reload = 0;
static volatile sig_atomic_t want_dump   = 0;

static void on_signal(i32 sig) {
  switch (sig) {
    case SIGHUP:  want_reload = 1;     break;
    case SIGUSR1: want_dump   = 1;     break;
    default:      ctl.running = false; break;
  }
}

/* argv strings are NUL-terminated, so the str8 can still be handed to libc/libbpf */
static str8 arg_str8(char* arg) {
  return string8_create(strlen(arg), (u8*)arg);
}

/* Rule loads are timed by the controller itself: benchmarks read the rule-update latency
 * from the log instead of polling the maps from outside. */
static f64 ms_since(const struct timespec start) {
  struct timespec now;
  clock_gettime(CLOCK_MONOTONIC, &now);

  return (f64)(now.tv_sec - start.tv_sec) * 1e3 + (f64)(now.tv_nsec - start.tv_nsec) / 1e6;
}

static void usage(const str8 name) {
  fprintf(stderr,
    "usage: %.*s -i <ifname> -r <rules> [-c <cgroup-path>] [-p <pin-dir>] [-k] [-g] [-n <s_cidr>] [-t <secs>] [-v]\n"
    "  -c  cgroup v2 directory for layer 2 (omit to run layer 1 only)\n"
    "  -p  bpffs directory for the pinned links (default " FW_PIN_ROOT "/<ifname>)\n"
    "  -k  keep the firewall enforcing after a clean stop (it always survives a crash)\n"
    "  -g  generic (SKB) XDP mode; without it, native mode or fail\n"
    "  -n  CIDR map size (benchmarks: 1000, 10000, 100000)\n"
    "  -t  tamper audit every <secs> seconds (default 1, 0 = off for benchmarks)\n"
    "  -v  verbose: debug messages, libbpf output and call sites\n"
    "signals: HUP reloads the rules, USR1 prints the counters\n",
    STR8_FMT(name)
  );
}

i32 main(i32 argc, char** argv) {
  FirewallOpts opts = {0};
  str8 rules = STR8_NULL;
  i64 audit_secs = 1;
  bool
    verbose = false,
    keep    = false;

  i32 opt;
  while ((opt = getopt(argc, argv, "i:c:r:p:kgn:t:vh")) != -1) {
    switch (opt) {
      case 'i': {
        opts.ifname = arg_str8(optarg);
        break;
      }
      case 'c': {
        opts.cgroup_path = arg_str8(optarg);
        break;
      }
      case 'r': {
        rules = arg_str8(optarg);
        break;
      }
      case 'p': {
        opts.pin_dir = arg_str8(optarg);
        break;
      }
      case 'k': {
        keep = true;
        break;
      }
      case 'g': {
        opts.xdp_generic = true;
        break;
      }
      case 'v': {
        verbose = true;
        break;
      }
      case 'n': {
        char* end = NULL;
        errno = 0;
        const u64 n = (u64)strtoul(optarg, &end, 10);
        if (errno != 0 || end == optarg || *end != '\0' || optarg[0] == '-' || n == 0 || n > UINT32_MAX) {
          fprintf(stderr, "fw: -n needs a positive integer, got '%s'\n", optarg); /* before the journal */
          return EXIT_FAILURE;
        }
        opts.s_cidr = (u32)n;
        break;
      }
      case 't': {
        char* end = NULL;
        errno = 0;
        audit_secs = (i64)strtol(optarg, &end, 10);
        if (errno != 0 || end == optarg || *end != '\0' || audit_secs < 0) {
          fprintf(stderr, "fw: -t needs seconds >= 0, got '%s'\n", optarg); /* before the journal */
          return EXIT_FAILURE;
        }
        break;
      }
      default: {
        usage(arg_str8(argv[0]));
        return EXIT_FAILURE;
      }
    }
  }

  if (opts.ifname.str == NULL || rules.str == NULL) {
    usage(arg_str8(argv[0]));
    return EXIT_FAILURE;
  }

  /* One pin directory per interface: two firewalls never take each other's links. */
  static char pin_dir[PATH_MAX];
  if (opts.pin_dir.str == NULL) {
    const i32 n = snprintf(pin_dir, sizeof(pin_dir), FW_PIN_ROOT "/%.*s", STR8_FMT(opts.ifname));
    if (n < 0 || (u64)n >= sizeof(pin_dir)) {
      fprintf(stderr, "fw: interface name too long\n"); /* before the journal */
      return EXIT_FAILURE;
    }

    opts.pin_dir = string8_create((u64)n, (u8*)pin_dir);
  }

  if (!journal_init(verbose)) {
    fprintf(stderr, "fw: %.*s\n", STR8_FMT(error_str(FW_ERR_NOMEM)));
    return EXIT_FAILURE;
  }

  Firewall* fw = NULL;
  error8 err = FW_OK;

  err = firewall_open(&fw, &opts);
  if (err != FW_OK)
    goto fail;

  /* Rules first, attach second: a program attached to empty maps lets
   * everything through until the rules land. */
  err = controller_init(&ctl, fw);
  if (err != FW_OK)
    goto fail;

  struct timespec t_load;
  clock_gettime(CLOCK_MONOTONIC, &t_load);
  err = controller_load_rules(&ctl, rules);
  if (err != FW_OK)
    goto fail;
  const f64 load_ms = ms_since(t_load);

  err = firewall_attach(fw);
  if (err != FW_OK)
    goto fail;

  err = firewall_pin(fw);
  if (err != FW_OK)
    goto fail;

  info_emitf("fw: xdp on %.*s (%s mode), layer 2 %s, audit %s, %s",
             STR8_FMT(opts.ifname),
             opts.xdp_generic ? "generic" : "native",
             opts.cgroup_path.str != NULL ? "on" : "off",
             audit_secs > 0 ? "on" : "off",
             firewall_pinned(fw) ? "pinned (survives a crash)" : "not pinned (fails open)");
  info_emitf("fw: %u rules loaded in %.3f ms", ctl.s_rules, load_ms);
  journal_flush();

  struct timespec last_audit;
  clock_gettime(CLOCK_MONOTONIC, &last_audit);

  signal(SIGINT,  on_signal);
  signal(SIGTERM, on_signal);
  signal(SIGHUP,  on_signal);
  signal(SIGUSR1, on_signal);

  while (ctl.running) {
    err = controller_poll(&ctl, 100);
    if (err != FW_OK && err != FW_ERR_AGAIN)
      break;
    err = FW_OK;

    if (want_reload) {
      want_reload = 0;
      /* A bad file keeps the running policy: report it, don't exit. */
      struct timespec t_reload;
      clock_gettime(CLOCK_MONOTONIC, &t_reload);
      const error8 rerr = controller_load_rules(&ctl, rules);
      const f64 ms = ms_since(t_reload);

      if (rerr == FW_OK)
        info_emitf("fw: reload: %.*s (%u rules) in %.3f ms", STR8_FMT(error_str(rerr)), ctl.s_rules, ms);
      else
        error_emitf("fw: reload: %.*s (%u rules) in %.3f ms", STR8_FMT(error_str(rerr)), ctl.s_rules, ms);
      journal_flush();
    }

    if (want_dump) {
      want_dump = 0;
      controller_dump_counters(&ctl, stdout);
    }

    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    if (audit_secs > 0 && now.tv_sec - last_audit.tv_sec >= audit_secs) {
      last_audit = now;

      /* Policy lives in maps any CAP_BPF process can open by id: restore what
       * was changed or detached from outside, and say so. */
      u32 maps  = 0;
      u32 links = 0;
      const error8 aerr = controller_audit(&ctl, &maps);
      const error8 verr = firewall_verify(fw, &links);

      if (maps != 0 || links != 0)
        warn_emitf("fw: tamper detected: %u policy maps and %u attachments repaired", maps, links);
      if (aerr != FW_OK || verr != FW_OK)
        error_emitf("fw: audit: %.*s", STR8_FMT(error_str(aerr != FW_OK ? aerr : verr)));
      journal_flush();
    }
  }

  controller_dump_counters(&ctl, stdout);

  /* A signal is a deliberate stop: remove the firewall unless asked to keep it. Any other
   * way out (an error below, a crash) leaves it pinned and enforcing. */
  if (err == FW_OK && !keep && firewall_pinned(fw)) {
    firewall_stop(fw);
    info_emit(STR8_LIT("fw: stopped: programs detached"));
  } else if (err == FW_OK && firewall_pinned(fw)) {
    info_emitf("fw: stopped: the firewall stays attached, pinned at %.*s", STR8_FMT(opts.pin_dir));
  }

  journal_flush();

fail:
  if (err != FW_OK)
    error_emitf("fw: %.*s", STR8_FMT(error_str(err)));

  controller_free(&ctl);
  firewall_close(fw);
  journal_free();

  return err == FW_OK ? EXIT_SUCCESS : EXIT_FAILURE;
}
