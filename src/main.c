#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <getopt.h>
#include <errno.h>

#include "firewall.h"
#include "controller.h"

/**
 * @file main.c
 * @brief fw: two-layer eBPF firewall controller
 *
 * usage: fw -i <ifname> -r <rules> [-c <cgroup-path>] [-p <pin-dir>] [-g] [-n <s_cidr>]
 *
 * Signals: SIGINT/SIGTERM stop, SIGHUP reloads the rule file, SIGUSR1 prints the counters.
 */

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

static void usage(const str8 name) {
  fprintf(stderr,
    "usage: %.*s -i <ifname> -r <rules> [-c <cgroup-path>] [-p <pin-dir>] [-g] [-n <s_cidr>]\n"
    "  -c  cgroup v2 directory for layer 2 (omit to run layer 1 only)\n"
    "  -g  generic (SKB) XDP mode; without it, native mode or fail\n"
    "  -n  CIDR map size (benchmarks: 1000, 10000, 100000)\n"
    "signals: HUP reloads the rules, USR1 prints the counters\n",
    STR8_FMT(name)
  );
}

i32 main(i32 argc, char** argv) {
  FirewallOpts opts = {0};
  str8 rules = STR8_NULL;

  i32 opt;
  while ((opt = getopt(argc, argv, "i:c:r:p:gn:h")) != -1) {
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
      case 'g': {
        opts.xdp_generic = true;
        break;
      }
      case 'n': {
        char* end = NULL;
        errno = 0;
        const unsigned long n = strtoul(optarg, &end, 10);
        if (errno != 0 || end == optarg || *end != '\0' || optarg[0] == '-' || n == 0 || n > UINT32_MAX) {
          fprintf(stderr, "fw: -n needs a positive integer, got '%s'\n", optarg);
          return EXIT_FAILURE;
        }
        opts.s_cidr = (u32)n;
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

  Firewall* fw = NULL;
  error8 err = FW_OK;

  err = firewall_open(&fw, &opts);
  if (err != FW_OK)
    goto fail;

  err = firewall_attach(fw);
  if (err != FW_OK)
    goto fail;

  fprintf(stderr, "fw: xdp on %.*s (%s mode), layer 2 %s\n",
          STR8_FMT(opts.ifname),
          opts.xdp_generic ? "generic" : "native",
          opts.cgroup_path.str != NULL ? "on" : "off");

  err = firewall_pin(fw);
  if (err != FW_OK)
    goto fail;

  err = controller_init(&ctl, fw);
  if (err != FW_OK)
    goto fail;

  err = controller_load_rules(&ctl, rules);
  if (err != FW_OK)
    goto fail;
  fprintf(stderr, "fw: %u rules loaded\n", ctl.s_rules);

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
      const error8 rerr = controller_load_rules(&ctl, rules);
      fprintf(stderr, "fw: reload: %.*s (%u rules)\n", STR8_FMT(error_str(rerr)), ctl.s_rules);
    }

    if (want_dump) {
      want_dump = 0;
      controller_dump_counters(&ctl, stdout);
    }
  }

  controller_dump_counters(&ctl, stdout);

fail:
  if (err != FW_OK)
    fprintf(stderr, "fw: %.*s\n", STR8_FMT(error_str(err)));

  controller_free(&ctl);
  firewall_close(fw);
  return err == FW_OK ? EXIT_SUCCESS : EXIT_FAILURE;
}
