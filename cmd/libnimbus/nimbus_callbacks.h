// Callbacks from the nimbus core to the Network Extension (ADR-0047).
#ifndef NIMBUS_CALLBACKS_H
#define NIMBUS_CALLBACKS_H

// nimbus_settings_fn applies network settings (JSON, see embed.Settings)
// and returns 0 once they are in effect, or non-zero if they failed.
typedef int (*nimbus_settings_fn)(void *ctx, const char *settings_json);

// Failure codes nimbus_start stores in *code (ADR-0048).
#define NIMBUS_START_FAILED 1
#define NIMBUS_START_NOT_JOINED 3

// nimbus_log_fn receives one log line.
typedef void (*nimbus_log_fn)(void *ctx, const char *line);

static inline int nimbus_call_settings(nimbus_settings_fn f, void *ctx, const char *j) { return f(ctx, j); }
static inline void nimbus_call_log(nimbus_log_fn f, void *ctx, const char *l) { f(ctx, l); }

#endif
