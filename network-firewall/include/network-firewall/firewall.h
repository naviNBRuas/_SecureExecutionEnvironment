#ifndef NETWORK_FIREWALL_H
#define NETWORK_FIREWALL_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct CNetworkFirewall netfw_context_t;

// Create a new firewall instance
netfw_context_t *netfw_new(void);

// Free the firewall instance
void netfw_free(netfw_context_t *fw);

// Process a packet
// Returns: 0=Allow, 1=Deny, 2=Log, 3=Redirect, -1=Error
int netfw_process_packet(netfw_context_t *fw, const unsigned char *data, unsigned long len);

// Add a simple rule
// protocol: 0=Any, 1=TCP, 2=UDP, 3=ICMP
// action: 0=Allow, 1=Deny
// Returns: 0=Success, -1=Error
int netfw_add_rule_simple(
    netfw_context_t *fw,
    const char *id,
    const unsigned char *src_ip, // 4 bytes IPv4, or NULL
    const unsigned char *dst_ip, // 4 bytes IPv4, or NULL
    unsigned short src_port,
    unsigned short dst_port,
    int protocol,
    int action
);

#ifdef __cplusplus
}
#endif

#endif // NETWORK_FIREWALL_H
