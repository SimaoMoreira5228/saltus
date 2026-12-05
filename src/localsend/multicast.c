#include "multicast.h"

#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET socket_type;
#define close_socket closesocket
#else
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int socket_type;
#define close_socket close
#endif

static struct sockaddr_in endpoint(const uint8_t address[4], uint16_t port)
{
    struct sockaddr_in result;
    memset(&result, 0, sizeof result);
    result.sin_family = AF_INET;
    result.sin_port = htons(port);
    memcpy(&result.sin_addr, address, 4);
    return result;
}

static int set_option(socket_type handle, int level, int name, const void *value, size_t length)
{
    return setsockopt(handle, level, name, (const char *)value, (int)length);
}

intptr_t saltus_multicast_open(const uint8_t group[4], uint16_t port,
                               const uint8_t (*interfaces)[4], size_t count)
{
#ifdef _WIN32
    WSADATA data;
    if (WSAStartup(MAKEWORD(2, 2), &data) != 0) {
        return -1;
    }
#endif

    socket_type handle = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if ((intptr_t)handle < 0) {
        return -1;
    }

    int enabled = 1;
    set_option(handle, SOL_SOCKET, SO_REUSEADDR, &enabled, sizeof enabled);
#ifdef SO_REUSEPORT
    set_option(handle, SOL_SOCKET, SO_REUSEPORT, &enabled, sizeof enabled);
#endif

    const uint8_t any[4] = {0};
    struct sockaddr_in local = endpoint(any, port);
    if (bind(handle, (const struct sockaddr *)&local, sizeof local) != 0) {
        close_socket(handle);
        return -1;
    }

    size_t joined = 0;
    for (size_t i = 0; i < count; i++) {
        struct ip_mreq membership;
        memcpy(&membership.imr_multiaddr, group, 4);
        memcpy(&membership.imr_interface, interfaces[i], 4);
        if (set_option(handle, IPPROTO_IP, IP_ADD_MEMBERSHIP, &membership, sizeof membership) == 0) {
            joined++;
        }
    }
    if (joined == 0) {
        close_socket(handle);
        return -1;
    }

    return (intptr_t)handle;
}

int saltus_multicast_send(intptr_t handle, const uint8_t group[4], uint16_t port,
                          const uint8_t interface_address[4], const void *data, size_t length)
{
    socket_type socket_handle = (socket_type)handle;
    if (set_option(socket_handle, IPPROTO_IP, IP_MULTICAST_IF, interface_address, 4) != 0) {
        return -1;
    }

    struct sockaddr_in target = endpoint(group, port);
    long sent = sendto(socket_handle, (const char *)data, (int)length, 0,
                       (const struct sockaddr *)&target, sizeof target);
    return sent == (long)length ? 0 : -1;
}

int saltus_multicast_receive(intptr_t handle, void *buffer, size_t capacity,
                             uint8_t sender[4], int timeout_ms)
{
    socket_type socket_handle = (socket_type)handle;
    fd_set readable;
    FD_ZERO(&readable);
    FD_SET(socket_handle, &readable);

    struct timeval timeout;
    timeout.tv_sec = timeout_ms / 1000;
    timeout.tv_usec = (timeout_ms % 1000) * 1000;
    if (select((int)socket_handle + 1, &readable, NULL, NULL, &timeout) <= 0) {
        return 0;
    }

    struct sockaddr_in source;
    socklen_t source_length = sizeof source;
    long received = recvfrom(socket_handle, (char *)buffer, (int)capacity, 0,
                             (struct sockaddr *)&source, &source_length);
    if (received < 0) {
        return 0;
    }

    memcpy(sender, &source.sin_addr, 4);
    return (int)received;
}

void saltus_multicast_close(intptr_t handle)
{
    close_socket((socket_type)handle);
}
