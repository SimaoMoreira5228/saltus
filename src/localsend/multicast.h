#include <stddef.h>
#include <stdint.h>

intptr_t saltus_multicast_open(const uint8_t group[4], uint16_t port,
                               const uint8_t (*interfaces)[4], size_t count);

int saltus_multicast_send(intptr_t handle, const uint8_t group[4], uint16_t port,
                          const uint8_t interface_address[4], const void *data, size_t length);

int saltus_multicast_receive(intptr_t handle, void *buffer, size_t capacity,
                             uint8_t sender[4], int timeout_ms);

void saltus_multicast_close(intptr_t handle);
