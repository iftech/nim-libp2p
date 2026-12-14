// A parse error and a lifecycle error reach the C host with the exact message.
#include "../examples/common.h"

#include <inttypes.h>

typedef struct {
  const char *name;
  Libp2pConfig cfg;
  char want[256];
} BadConfig;

static bool rejectsConfig(const BadConfig *c) {
  CreateWaiter w;
  memset(&w, 0, sizeof(w));
  libp2p_ctx_create(&c->cfg, on_created, &w);
  wait_done(&w.done);
  if (w.ctx)
    libp2p_ctx_destroy(w.ctx);
  if (w.err_code == 0) {
    fprintf(stderr, "%s: create succeeded\n", c->name);
    return false;
  }
  if (strcmp(w.err, c->want) != 0) {
    fprintf(stderr, "%s: want '%s', got '%s'\n", c->name, c->want, w.err);
    return false;
  }
  printf("%s rejected: %s\n", c->name, w.err);
  return true;
}

static bool rejectsBadConfigs(void) {
  BadConfig cases[2];
  memset(cases, 0, sizeof(cases));

  cases[0].name = "service discovery setting without mount";
  cases[0].cfg.transports = TRANSPORT_TCP;
  cases[0].cfg.serviceDiscovery.disableXprPublishing = true;
  snprintf(cases[0].want, sizeof(cases[0].want),
           "service discovery settings require serviceDiscovery.mount");

  cases[1].name = "gossipsub maxMessageSize above the limit";
  cases[1].cfg.transports = TRANSPORT_TCP;
  cases[1].cfg.gossipsub.mount = true;
  cases[1].cfg.gossipsub.maxMessageSize = MAX_GOSSIPSUB_MESSAGE_SIZE + 1;
  snprintf(cases[1].want, sizeof(cases[1].want),
           "maxMessageSize exceeds the limit of %" PRId64 " bytes (%" PRId64
           ")",
           MAX_GOSSIPSUB_MESSAGE_SIZE, MAX_GOSSIPSUB_MESSAGE_SIZE + 1);

  bool ok = true;
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
    ok = rejectsConfig(&cases[i]) && ok;
  return ok;
}

static LibP2PCtx *createDiscoNode(void) {
  NimFfiStr addrSlot = nimffi_str("/ip4/127.0.0.1/tcp/0");
  Libp2pConfig cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.serviceDiscovery.mount = true;
  cfg.addrs.data = &addrSlot;
  cfg.addrs.len = 1;
  cfg.transports = TRANSPORT_TCP;
  return await_create(&cfg, "disco node");
}

// Discovery needs a listening switch (issue #3003).
static bool rejectsDiscoBeforeStart(void) {
  LibP2PCtx *ctx = createDiscoNode();
  if (!ctx)
    return false;

  BoolWaiter bw;
  memset(&bw, 0, sizeof(bw));
  libp2p_ctx_service_disco_start(ctx, on_bool, &bw);
  wait_done(&bw.done);
  libp2p_ctx_destroy(ctx);

  const char *want = "switch not started; call libp2p_ctx_start first";
  if (bw.err_code == 0 || strcmp(bw.err, want) != 0) {
    fprintf(stderr,
            "service_disco_start before ctx_start: want '%s', got %d '%s'\n",
            want, bw.err_code, bw.err);
    return false;
  }
  printf("service_disco_start before ctx_start rejected: %s\n", bw.err);
  return true;
}

// The second registration of one interest replies false (issue #3644).
static bool reportsRepeatedInterest(void) {
  LibP2PCtx *ctx = createDiscoNode();
  if (!ctx)
    return false;

  bool ok = false;
  BoolWaiter first, second;
  NimFfiStr service = nimffi_str("ffi-contract-interest");
  if (!AWAIT_BOOL(first, libp2p_ctx_start(ctx, on_bool, &first), "start") ||
      !AWAIT_BOOL(first,
                  libp2p_ctx_service_disco_register_interest(ctx, service,
                                                             on_bool, &first),
                  "first register_interest") ||
      !AWAIT_BOOL(second,
                  libp2p_ctx_service_disco_register_interest(ctx, service,
                                                             on_bool, &second),
                  "second register_interest"))
    goto cleanup;

  ok = first.value && !second.value;
  if (!ok)
    fprintf(stderr, "register_interest: want true then false, got %d then %d\n",
            first.value, second.value);
  else
    printf("repeated register_interest replied false\n");

cleanup:
  libp2p_ctx_destroy(ctx);
  return ok;
}

// A disco call between stop and start fails (issue #3675).
static bool rejectsDiscoAfterStop(void) {
  LibP2PCtx *ctx = createDiscoNode();
  if (!ctx)
    return false;

  bool ok = false;
  BoolWaiter bw;
  NimFfiStr service = nimffi_str("ffi-contract-paused");
  const char *want =
      "service discovery stopped; call libp2p_ctx_service_disco_start first";
  if (!AWAIT_BOOL(bw, libp2p_ctx_start(ctx, on_bool, &bw), "start") ||
      !AWAIT_BOOL(bw, libp2p_ctx_service_disco_stop(ctx, on_bool, &bw),
                  "service_disco_stop"))
    goto cleanup;

  memset(&bw, 0, sizeof(bw));
  libp2p_ctx_service_disco_register_interest(ctx, service, on_bool, &bw);
  wait_done(&bw.done);
  if (bw.err_code == 0 || strcmp(bw.err, want) != 0) {
    fprintf(stderr, "register_interest after stop: want '%s', got %d '%s'\n",
            want, bw.err_code, bw.err);
    goto cleanup;
  }

  ok = AWAIT_BOOL(bw, libp2p_ctx_service_disco_start(ctx, on_bool, &bw),
                  "service_disco_start") &&
       AWAIT_BOOL(bw,
                  libp2p_ctx_service_disco_register_interest(ctx, service,
                                                             on_bool, &bw),
                  "register_interest after resume");
  if (ok)
    printf("disco call after stop rejected: %s\n", want);

cleanup:
  libp2p_ctx_destroy(ctx);
  return ok;
}

int main(void) {
  bool ok = rejectsBadConfigs();
  ok = rejectsDiscoBeforeStart() && ok;
  ok = reportsRepeatedInterest() && ok;
  ok = rejectsDiscoAfterStop() && ok;
  return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
