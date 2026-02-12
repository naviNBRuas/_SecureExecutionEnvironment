#ifndef CAPABILITY_SECURITY_H
#define CAPABILITY_SECURITY_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Opaque structure for capability set */
typedef struct CapSetWrapper cap_set_t;

/* Capability Values */
typedef enum {
    CAP_VAL_CHOWN = 0,
    CAP_VAL_DAC_OVERRIDE = 1,
    CAP_VAL_DAC_READ_SEARCH = 2,
    CAP_VAL_FOWNER = 3,
    CAP_VAL_FSETID = 4,
    CAP_VAL_KILL = 5,
    CAP_VAL_SETGID = 6,
    CAP_VAL_SETUID = 7,
    CAP_VAL_SETPCAP = 8,
    CAP_VAL_LINUX_IMMUTABLE = 9,
    CAP_VAL_NET_BIND_SERVICE = 10,
    CAP_VAL_NET_BROADCAST = 11,
    CAP_VAL_NET_ADMIN = 12,
    CAP_VAL_NET_RAW = 13,
    CAP_VAL_IPC_LOCK = 14,
    CAP_VAL_IPC_OWNER = 15,
    CAP_VAL_SYS_MODULE = 16,
    CAP_VAL_SYS_RAWIO = 17,
    CAP_VAL_SYS_CHROOT = 18,
    CAP_VAL_SYS_PTRACE = 19,
    CAP_VAL_SYS_PACCT = 20,
    CAP_VAL_SYS_ADMIN = 21,
    CAP_VAL_SYS_BOOT = 22,
    CAP_VAL_SYS_NICE = 23,
    CAP_VAL_SYS_RESOURCE = 24,
    CAP_VAL_SYS_TIME = 25,
    CAP_VAL_SYS_TTY_CONFIG = 26,
    CAP_VAL_MKNOD = 27,
    CAP_VAL_LEASE = 28,
    CAP_VAL_AUDIT_WRITE = 29,
    CAP_VAL_AUDIT_CONTROL = 30,
    CAP_VAL_SETFCAP = 31,
    CAP_VAL_MAC_OVERRIDE = 32,
    CAP_VAL_MAC_ADMIN = 33,
    CAP_VAL_SYSLOG = 34,
    CAP_VAL_WAKE_ALARM = 35,
    CAP_VAL_BLOCK_SUSPEND = 36,
    CAP_VAL_AUDIT_READ = 37,
    CAP_VAL_PERFMON = 38,
    CAP_VAL_BPF = 39,
    CAP_VAL_CHECKPOINT_RESTORE = 40
} cap_value_t;

/* Error Codes */
#define CAP_OK 0
#define CAP_ERR_INVALID_SET -1
#define CAP_ERR_INVALID_CAP -2
#define CAP_ERR_NOT_SUPPORTED -3
#define CAP_ERR_PERMISSION_DENIED -4
#define CAP_ERR_APPLY_FAILED -5
#define CAP_ERR_FILE_NOT_FOUND -6
#define CAP_ERR_PARSE_FAILED -7
#define CAP_ERR_INTERNAL -8

/* Lifecycle Management */
cap_set_t *cap_set_new(void);
void cap_set_free(cap_set_t *caps);

/* Set Manipulation */
int cap_set_add(cap_set_t *caps, uint8_t capability);
int cap_set_remove(cap_set_t *caps, uint8_t capability);
int cap_set_clear(cap_set_t *caps);
int cap_set_has(const cap_set_t *caps, uint8_t capability);

/* Application */
int cap_set_apply(const cap_set_t *caps);
int cap_set_apply_effective(const cap_set_t *caps);
int cap_set_apply_permitted(const cap_set_t *caps);
int cap_set_apply_inheritable(const cap_set_t *caps);
int cap_set_apply_ambient(const cap_set_t *caps);

/* Global Privilege Management */
int cap_drop_all(void);
int cap_drop_all_except(const cap_set_t *caps);
int cap_drop_bound_set(uint8_t capability);
int cap_set_securebits(uint32_t bits);
int cap_get_securebits(void);

/* File Capabilities */
cap_set_t *cap_file_get(const char *path);
int cap_file_set(const char *path, const cap_set_t *caps);
int cap_file_remove(const char *path);

/* Templates */
cap_set_t *cap_template_load(const char *name);

/* Introspection */
cap_set_t *cap_get_current(void);
cap_set_t *cap_get_proc(int pid);
int cap_is_supported(uint8_t capability);
const char *cap_to_name(uint8_t capability);
int cap_from_name(const char *name);

#ifdef __cplusplus
}
#endif

#endif /* CAPABILITY_SECURITY_H */
