#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SALTUS_IROH_FAILED (-1)
#define SALTUS_IROH_CANCELED (-2)

typedef struct saltus_iroh saltus_iroh;

// NOTE: `secret_key` and `out` are 32 bytes; translate-c loses `const` on array pointers.

// NOTE: with relays on, a null `relay_url` means the public ones.
saltus_iroh *saltus_iroh_open(bool use_relays, const uint8_t *relay_url, size_t relay_url_length,
                              const uint8_t *secret_key, bool listens);

intptr_t saltus_iroh_address(saltus_iroh *iroh, uint8_t *out, size_t capacity);

int saltus_iroh_accept(saltus_iroh *iroh, const uint8_t *expected, size_t length);

int saltus_iroh_connect(saltus_iroh *iroh, const uint8_t *address, size_t length);

intptr_t saltus_iroh_read(saltus_iroh *iroh, uint8_t *out, size_t capacity);

int saltus_iroh_write(saltus_iroh *iroh, const uint8_t *data, size_t length);

int saltus_iroh_remote(saltus_iroh *iroh, uint8_t *out);

bool saltus_iroh_relayed(saltus_iroh *iroh);

void saltus_iroh_cancel(saltus_iroh *iroh);

void saltus_iroh_close(saltus_iroh *iroh);
