#ifndef RUNTIME_POLICY_ENFORCER_H
#define RUNTIME_POLICY_ENFORCER_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>

/* Opaque types */
typedef struct PolicyEnforcer PolicyEnforcer;
typedef struct Policy Policy;

/* Create a new policy enforcer instance */
PolicyEnforcer* policy_enforcer_new(void);

/* Free a policy enforcer instance */
void policy_enforcer_free(PolicyEnforcer* enforcer);

/* Load a policy from a file (JSON or YAML) */
Policy* policy_load(const char* path);

/* Free a policy instance */
void policy_free(Policy* policy);

/* Apply a policy to the enforcer. Returns 0 on success, -1 on failure. */
int policy_enforcer_apply(PolicyEnforcer* enforcer, const Policy* policy);

/* Check if a file operation is allowed. Returns 1 if allowed, 0 otherwise. */
/* operations: read, write, execute, stat, delete, create, chmod, chown */
int policy_check_file(PolicyEnforcer* enforcer, const char* path, const char* operation);

/* Check if a network operation is allowed. Returns 1 if allowed, 0 otherwise. */
/* protocol: tcp, udp, icmp, any */
/* direction: bind, connect, accept, send, receive */
int policy_check_network(PolicyEnforcer* enforcer, const char* protocol, const char* address, uint16_t port, const char* direction);

/* Policy statistics structure */
typedef struct {
    uint64_t checks_performed;
    uint64_t checks_allowed;
    uint64_t checks_denied;
    uint64_t checks_audited;
    uint64_t policy_updates;
    uint64_t violations;
} PolicyStats;

/* Get policy statistics. Returns 0 on success, -1 on failure. */
int policy_get_stats(PolicyEnforcer* enforcer, PolicyStats* stats);

/* Policy Actions */
typedef enum {
    POLICY_ACTION_ALLOW = 0,
    POLICY_ACTION_DENY = 1,
    POLICY_ACTION_AUDIT = 2,
    POLICY_ACTION_PROMPT = 3
} PolicyAction;

/* Policy Types */
typedef enum {
    POLICY_TYPE_FILE = 0,
    POLICY_TYPE_NETWORK = 1,
    POLICY_TYPE_PROCESS = 2,
    POLICY_TYPE_IPC = 3,
    POLICY_TYPE_DATAFLOW = 4,
    POLICY_TYPE_CAPABILITY = 5,
    POLICY_TYPE_CUSTOM = 6
} PolicyType;

/* Violation Info */
typedef struct {
    int policy_type;
    int action;
    const char* resource;
    const char* operation;
    int32_t pid;
    uint32_t uid;
    uint64_t timestamp;
    const char* message;
} PolicyViolationInfo;

/* Audit callback type */
typedef void (*PolicyAuditCallback)(const PolicyViolationInfo* info);

/* Set audit handler. Returns 0 on success, -1 on failure. */
int policy_set_audit_handler(PolicyEnforcer* enforcer, PolicyAuditCallback callback);

#ifdef __cplusplus
}
#endif

#endif /* RUNTIME_POLICY_ENFORCER_H */
