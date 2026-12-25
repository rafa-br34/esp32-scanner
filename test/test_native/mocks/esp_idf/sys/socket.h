#ifndef TEST_ESP_IDF_SYS_SOCKET_H
#define TEST_ESP_IDF_SYS_SOCKET_H

/*
 * The firmware targets lwIP/POSIX sockets.  Windows' native build uses
 * Winsock's compatible names; no socket is opened by the host tests.
 */
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include_next <sys/socket.h>
#endif

#endif
