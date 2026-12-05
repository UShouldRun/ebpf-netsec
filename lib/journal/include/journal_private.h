#ifndef __JOURNAL_PRIVATE_H__
#define __JOURNAL_PRIVATE_H__

#include <inttypes.h>
#include <stdarg.h>
#include <string.h>

#include <bpf/libbpf.h>

#include "journal.h"

i32 __journal_libbpf_print (enum libbpf_print_level level, const char* fmt, va_list args);

#endif // !__JOURNAL_PRIVATE_H__
