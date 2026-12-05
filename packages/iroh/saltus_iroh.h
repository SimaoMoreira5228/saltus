#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SALTUS_IROH_FAILED (-1)
#define SALTUS_IROH_CANCELED (-2)

typedef struct saltus_iroh saltus_iroh;

saltus_iroh *saltus_iroh_open(bool use_relays);

intptr_t saltus_iroh_address(saltus_iroh *iroh, uint8_t *out, size_t capacity);

int saltus_iroh_accept(saltus_iroh *iroh);

int saltus_iroh_connect(saltus_iroh *iroh, const uint8_t *address, size_t length);

intptr_t saltus_iroh_read(saltus_iroh *iroh, uint8_t *out, size_t capacity);

int saltus_iroh_write(saltus_iroh *iroh, const uint8_t *data, size_t length);

bool saltus_iroh_relayed(saltus_iroh *iroh);

void saltus_iroh_cancel(saltus_iroh *iroh);

void saltus_iroh_close(saltus_iroh *iroh);
